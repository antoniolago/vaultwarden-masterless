//! Minimal read/write access to the Vaultwarden database.
//!
//! Provisioning organisations, group memberships and collection permissions is
//! not exposed by Vaultwarden's HTTP API (its admin API can only list and delete
//! organisations, and group/collection endpoints require a logged-in org admin
//! session), so the reconciler writes the same rows Vaultwarden itself writes.
//!
//! Two things keep that honest:
//!  * only rows that Vaultwarden treats as data are written — no schema change;
//!  * the column set used here exists in every schema version that has groups
//!    (`ORG_GROUPS_ENABLED` support, Vaultwarden >= 1.29), for both SQLite and
//!    PostgreSQL.
//!
//! Reads and writes go through one small query/exec pair so the business logic
//! is written once and each driver only supplies its binding/decoding rules.

use std::sync::{Arc, Mutex};

use tokio_postgres::types::{ToSql, Type};
use tokio_postgres::{Client, NoTls};

use crate::errors::{AppError, AppResult};

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    S(String),
    B(bool),
    I(i64),
}

impl Val {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Val::S(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Val::I(i) => Some(*i),
            _ => None,
        }
    }
}

impl ToSql for Val {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut tokio_postgres::types::private::BytesMut,
    ) -> Result<tokio_postgres::types::IsNull, Box<dyn std::error::Error + Sync + Send>>
    where
        Self: Sized,
    {
        match self {
            Val::Null => Ok(tokio_postgres::types::IsNull::Yes),
            Val::S(s) => s.to_sql(ty, out),
            Val::B(b) => b.to_sql(ty, out),
            Val::I(i) => match *ty {
                Type::INT2 => (*i as i16).to_sql(ty, out),
                Type::INT4 => (*i as i32).to_sql(ty, out),
                _ => i.to_sql(ty, out),
            },
        }
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }

    tokio_postgres::types::to_sql_checked!();
}

pub struct VwUser {
    pub uuid: String,
    pub email: String,
    pub public_key: Option<String>,
}

pub struct MembershipRow {
    pub uuid: String,
    pub akey: String,
    pub status: i64,
    pub atype: i64,
}

/// One Vaultwarden Postgres connection, re-opened on demand.
///
/// The reconciler used to keep the single `Client` it got at startup. A server
/// side drop (restart, `pg_terminate_backend` during a restore, network blip)
/// kills the background connection task, and from then on every statement
/// answers `connection closed` for the rest of the process lifetime — which is
/// how organisation provisioning stayed silently broken for hours while logins
/// kept working. Keeping the URL lets the next statement reconnect instead.
pub struct PgLink {
    url: String,
    client: tokio::sync::Mutex<Option<Client>>,
}

impl PgLink {
    async fn open(url: &str) -> AppResult<Client> {
        let (client, connection) = tokio_postgres::connect(url, NoTls)
            .await
            .map_err(|e| AppError::DatabaseError(format!("Vaultwarden Postgres connect failed: {e}")))?;
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::error!("Vaultwarden Postgres connection closed: {e}");
            }
        });
        Ok(client)
    }
}

pub enum VwDb {
    Sqlite(Arc<Mutex<rusqlite::Connection>>),
    Postgres(Arc<PgLink>),
}

impl VwDb {
    /// Accepts `sqlite:///abs/path`, `sqlite:/path`, a bare path, or a
    /// `postgres://` / `postgresql://` URL.
    pub async fn connect(url: &str) -> AppResult<Self> {
        if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            let client = PgLink::open(url).await?;
            return Ok(VwDb::Postgres(Arc::new(PgLink {
                url: url.to_string(),
                client: tokio::sync::Mutex::new(Some(client)),
            })));
        }

        let path = url
            .strip_prefix("sqlite://")
            .or_else(|| url.strip_prefix("sqlite:"))
            .unwrap_or(url);
        if path.is_empty() {
            return Err(AppError::DatabaseError("empty SQLite path".into()));
        }
        let conn = rusqlite::Connection::open(path)
            .map_err(|e| AppError::DatabaseError(format!("Open Vaultwarden SQLite failed: {e}")))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| AppError::DatabaseError(e.to_string()))?;
        Ok(VwDb::Sqlite(Arc::new(Mutex::new(conn))))
    }

    fn now_expr(&self) -> &'static str {
        match self {
            VwDb::Sqlite(_) => "datetime('now')",
            VwDb::Postgres(_) => "NOW()",
        }
    }

    fn pg_sql(sql: &str) -> String {
        let mut out = String::with_capacity(sql.len() + 8);
        let mut n = 0;
        for ch in sql.chars() {
            if ch == '?' {
                n += 1;
                out.push('$');
                out.push_str(&n.to_string());
            } else {
                out.push(ch);
            }
        }
        out
    }

    pub async fn exec(&self, sql: &str, params: &[Val]) -> AppResult<u64> {
        match self {
            VwDb::Sqlite(conn) => {
                let conn = conn.clone();
                let sql = sql.to_string();
                let params = params.to_vec();
                tokio::task::spawn_blocking(move || {
                    let conn = conn
                        .lock()
                        .map_err(|e| AppError::DatabaseError(e.to_string()))?;
                    let values: Vec<rusqlite::types::Value> = params.iter().map(sqlite_value).collect();
                    conn.execute(&sql, rusqlite::params_from_iter(values))
                        .map(|n| n as u64)
                        .map_err(|e| AppError::DatabaseError(format!("{e} — {sql}")))
                })
                .await
                .map_err(|e| AppError::DatabaseError(e.to_string()))?
            }
            VwDb::Postgres(link) => {
                let sql = Self::pg_sql(sql);
                let refs: Vec<&(dyn ToSql + Sync)> =
                    params.iter().map(|v| v as &(dyn ToSql + Sync)).collect();
                let mut guard = link.client.lock().await;
                let mut retried = false;
                loop {
                    if guard.is_none() {
                        *guard = Some(PgLink::open(&link.url).await?);
                    }
                    let executed = {
                        let client = guard.as_ref().expect("client is present");
                        client.execute(&sql, &refs).await
                    };
                    match executed {
                        Ok(n) => return Ok(n),
                        Err(e) if !retried && e.is_closed() => {
                            tracing::warn!(
                                "Vaultwarden Postgres connection was closed ({e}) — reconnecting"
                            );
                            retried = true;
                            *guard = None;
                        }
                        Err(e) => return Err(AppError::DatabaseError(format!("{e} — {sql}"))),
                    }
                }
            }
        }
    }

    pub async fn query(&self, sql: &str, params: &[Val]) -> AppResult<Vec<Vec<Val>>> {
        match self {
            VwDb::Sqlite(conn) => {
                let conn = conn.clone();
                let sql = sql.to_string();
                let params = params.to_vec();
                tokio::task::spawn_blocking(move || {
                    let conn = conn
                        .lock()
                        .map_err(|e| AppError::DatabaseError(e.to_string()))?;
                    let values: Vec<rusqlite::types::Value> = params.iter().map(sqlite_value).collect();
                    let mut stmt = conn
                        .prepare(&sql)
                        .map_err(|e| AppError::DatabaseError(format!("{e} — {sql}")))?;
                    let cols = stmt.column_count();
                    let mut rows = stmt
                        .query(rusqlite::params_from_iter(values))
                        .map_err(|e| AppError::DatabaseError(format!("{e} — {sql}")))?;
                    let mut out = Vec::new();
                    while let Some(row) = rows
                        .next()
                        .map_err(|e| AppError::DatabaseError(e.to_string()))?
                    {
                        let mut vals = Vec::with_capacity(cols);
                        for i in 0..cols {
                            let v = match row.get_ref(i) {
                                Ok(rusqlite::types::ValueRef::Null) => Val::Null,
                                Ok(rusqlite::types::ValueRef::Integer(i)) => Val::I(i),
                                Ok(rusqlite::types::ValueRef::Real(f)) => Val::I(f as i64),
                                Ok(rusqlite::types::ValueRef::Text(t)) => {
                                    Val::S(String::from_utf8_lossy(t).to_string())
                                }
                                Ok(rusqlite::types::ValueRef::Blob(b)) => {
                                    Val::S(String::from_utf8_lossy(b).to_string())
                                }
                                Err(e) => return Err(AppError::DatabaseError(e.to_string())),
                            };
                            vals.push(v);
                        }
                        out.push(vals);
                    }
                    Ok(out)
                })
                .await
                .map_err(|e| AppError::DatabaseError(e.to_string()))?
            }
            VwDb::Postgres(link) => {
                let sql = Self::pg_sql(sql);
                let refs: Vec<&(dyn ToSql + Sync)> =
                    params.iter().map(|v| v as &(dyn ToSql + Sync)).collect();
                let mut guard = link.client.lock().await;
                let mut retried = false;
                let rows = loop {
                    if guard.is_none() {
                        *guard = Some(PgLink::open(&link.url).await?);
                    }
                    let fetched = {
                        let client = guard.as_ref().expect("client is present");
                        client.query(&sql, &refs).await
                    };
                    match fetched {
                        Ok(rows) => break rows,
                        Err(e) if !retried && e.is_closed() => {
                            tracing::warn!(
                                "Vaultwarden Postgres connection was closed ({e}) — reconnecting"
                            );
                            retried = true;
                            *guard = None;
                        }
                        Err(e) => return Err(AppError::DatabaseError(format!("{e} — {sql}"))),
                    }
                };
                drop(guard);
                let mut out = Vec::with_capacity(rows.len());
                for row in rows {
                    let mut vals = Vec::with_capacity(row.len());
                    for (i, col) in row.columns().iter().enumerate() {
                        vals.push(match *col.type_() {
                            Type::BOOL => row
                                .try_get::<_, Option<bool>>(i)
                                .ok()
                                .flatten()
                                .map(|v| Val::B(v))
                                .unwrap_or(Val::Null),
                            Type::INT2 | Type::INT4 | Type::INT8 => row
                                .try_get::<_, Option<i64>>(i)
                                .ok()
                                .flatten()
                                .map(Val::I)
                                .unwrap_or(Val::Null),
                            _ => row
                                .try_get::<_, Option<String>>(i)
                                .ok()
                                .flatten()
                                .map(Val::S)
                                .unwrap_or(Val::Null),
                        });
                    }
                    out.push(vals);
                }
                Ok(out)
            }
        }
    }

    // --- Users ---

    pub async fn user_by_email(&self, email: &str) -> AppResult<Option<VwUser>> {
        let rows = self
            .query(
                "SELECT uuid, email, public_key FROM users WHERE lower(email) = lower(?)",
                &[Val::S(email.to_string())],
            )
            .await?;
        Ok(rows.into_iter().next().map(|r| VwUser {
            uuid: col_str(&r, 0),
            email: col_str(&r, 1),
            public_key: r.get(2).and_then(|v| v.as_str()).map(|s| s.to_string()),
        }))
    }

    pub async fn user_by_id(&self, id: &str) -> AppResult<Option<VwUser>> {
        let rows = self
            .query(
                "SELECT uuid, email, public_key FROM users WHERE uuid = ?",
                &[Val::S(id.to_string())],
            )
            .await?;
        Ok(rows.into_iter().next().map(|r| VwUser {
            uuid: col_str(&r, 0),
            email: col_str(&r, 1),
            public_key: r.get(2).and_then(|v| v.as_str()).map(|s| s.to_string()),
        }))
    }

    /// Whether a Vaultwarden access token still describes an active session:
    /// the device belongs to the user and the user's `security_stamp` matches
    /// the one embedded in the JWT. Mirrors Vaultwarden's `UserHeaders` check.
    pub async fn session_is_active(
        &self,
        user_id: &str,
        device: &str,
        sstamp: &str,
    ) -> AppResult<bool> {
        let rows = self
            .query(
                "SELECT 1 FROM devices d \
                 JOIN users u ON u.uuid = d.user_uuid \
                 WHERE lower(d.uuid) = lower(?) \
                   AND lower(u.uuid) = lower(?) \
                   AND u.security_stamp = ? \
                 LIMIT 1",
                &[
                    Val::S(device.to_string()),
                    Val::S(user_id.to_string()),
                    Val::S(sstamp.to_string()),
                ],
            )
            .await?;
        Ok(!rows.is_empty())
    }

    /// The account email behind a device that already holds a live 2FA remember
    /// token, or `None`. Only the email leaves this query: the token itself stays
    /// where Vaultwarden keeps it, and only the client that earned it can present
    /// it.
    pub async fn email_for_remember_device(&self, device: &str) -> AppResult<Option<String>> {
        let rows = self
            .query(
                "SELECT u.email FROM devices d \
                 JOIN users u ON u.uuid = d.user_uuid \
                 WHERE lower(d.uuid) = lower(?) AND COALESCE(d.twofactor_remember, '') <> ''",
                &[Val::S(device.to_string())],
            )
            .await?;
        Ok(rows
            .into_iter()
            .next()
            .map(|row| col_str(&row, 0))
            .filter(|email| !email.is_empty()))
    }

    // --- Organisations ---

    pub async fn ensure_org(&self, uuid: &str, name: &str, billing_email: &str) -> AppResult<()> {
        self.exec(
            "INSERT INTO organizations (uuid, name, billing_email, private_key, public_key) \
             VALUES (?, ?, ?, NULL, NULL) ON CONFLICT DO NOTHING",
            &[
                Val::S(uuid.to_string()),
                Val::S(name.to_string()),
                Val::S(billing_email.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    // --- Organisation membership ---

    pub async fn membership(&self, org: &str, user: &str) -> AppResult<Option<MembershipRow>> {
        let rows = self
            .query(
                "SELECT uuid, akey, status, atype FROM users_organizations \
                 WHERE org_uuid = ? AND user_uuid = ?",
                &[Val::S(org.to_string()), Val::S(user.to_string())],
            )
            .await?;
        Ok(rows.into_iter().next().map(|r| MembershipRow {
            uuid: col_str(&r, 0),
            akey: col_str(&r, 1),
            status: r.get(2).and_then(|v| v.as_i64()).unwrap_or(0),
            atype: r.get(3).and_then(|v| v.as_i64()).unwrap_or(2),
        }))
    }

    pub async fn insert_membership(
        &self,
        uuid: &str,
        org: &str,
        user: &str,
        akey: &str,
        atype: i64,
    ) -> AppResult<()> {
        self.exec(
            "INSERT INTO users_organizations \
             (uuid, user_uuid, org_uuid, access_all, akey, status, atype) \
             VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
            &[
                Val::S(uuid.to_string()),
                Val::S(user.to_string()),
                Val::S(org.to_string()),
                Val::B(false),
                Val::S(akey.to_string()),
                Val::I(2), // MembershipStatus::Confirmed
                Val::I(atype),
            ],
        )
        .await?;
        Ok(())
    }

    pub async fn update_membership(&self, uuid: &str, akey: &str, atype: i64) -> AppResult<()> {
        self.exec(
            "UPDATE users_organizations SET akey = ?, status = ?, atype = ? WHERE uuid = ?",
            &[
                Val::S(akey.to_string()),
                Val::I(2),
                Val::I(atype),
                Val::S(uuid.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    // --- Groups ---

    pub async fn group_by_external_id(&self, org: &str, ext: &str) -> AppResult<Option<String>> {
        let rows = self
            .query(
                "SELECT uuid FROM groups WHERE organizations_uuid = ? AND external_id = ?",
                &[Val::S(org.to_string()), Val::S(ext.to_string())],
            )
            .await?;
        Ok(rows.into_iter().next().map(|r| col_str(&r, 0)))
    }

    pub async fn insert_group(&self, uuid: &str, org: &str, name: &str, ext: &str) -> AppResult<()> {
        let now = self.now_expr();
        let sql = format!(
            "INSERT INTO groups (uuid, organizations_uuid, name, access_all, external_id, \
             creation_date, revision_date) VALUES (?, ?, ?, ?, ?, {now}, {now}) \
             ON CONFLICT DO NOTHING"
        );
        self.exec(
            &sql,
            &[
                Val::S(uuid.to_string()),
                Val::S(org.to_string()),
                Val::S(name.to_string()),
                Val::B(false),
                Val::S(ext.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    pub async fn group_has_member(&self, group: &str, member: &str) -> AppResult<bool> {
        let rows = self
            .query(
                "SELECT 1 FROM groups_users WHERE groups_uuid = ? AND users_organizations_uuid = ?",
                &[Val::S(group.to_string()), Val::S(member.to_string())],
            )
            .await?;
        Ok(!rows.is_empty())
    }

    pub async fn add_group_member(&self, group: &str, member: &str) -> AppResult<()> {
        self.exec(
            "INSERT INTO groups_users (groups_uuid, users_organizations_uuid) \
             VALUES (?, ?) ON CONFLICT DO NOTHING",
            &[Val::S(group.to_string()), Val::S(member.to_string())],
        )
        .await?;
        Ok(())
    }

    pub async fn remove_group_member(&self, group: &str, member: &str) -> AppResult<()> {
        self.exec(
            "DELETE FROM groups_users WHERE groups_uuid = ? AND users_organizations_uuid = ?",
            &[Val::S(group.to_string()), Val::S(member.to_string())],
        )
        .await?;
        Ok(())
    }

    // --- Collections ---

    pub async fn collection_by_external_id(&self, org: &str, ext: &str) -> AppResult<Option<String>> {
        let rows = self
            .query(
                "SELECT uuid FROM collections WHERE org_uuid = ? AND external_id = ?",
                &[Val::S(org.to_string()), Val::S(ext.to_string())],
            )
            .await?;
        Ok(rows.into_iter().next().map(|r| col_str(&r, 0)))
    }

    pub async fn insert_collection(&self, uuid: &str, org: &str, name: &str, ext: &str) -> AppResult<()> {
        self.exec(
            "INSERT INTO collections (uuid, org_uuid, name, external_id) \
             VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
            &[
                Val::S(uuid.to_string()),
                Val::S(org.to_string()),
                Val::S(name.to_string()),
                Val::S(ext.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    /// The stored (sealed) name of a collection, to tell a sealed row from one
    /// written before names were encrypted.
    pub async fn collection_name(&self, org: &str, ext: &str) -> AppResult<Option<String>> {
        let rows = self
            .query(
                "SELECT name FROM collections WHERE org_uuid = ? AND external_id = ?",
                &[Val::S(org.to_string()), Val::S(ext.to_string())],
            )
            .await?;
        Ok(rows.into_iter().next().map(|r| col_str(&r, 0)))
    }

    pub async fn update_collection_name(&self, uuid: &str, name: &str) -> AppResult<()> {
        self.exec(
            "UPDATE collections SET name = ? WHERE uuid = ?",
            &[Val::S(name.to_string()), Val::S(uuid.to_string())],
        )
        .await?;
        Ok(())
    }

    pub async fn upsert_collection_group(
        &self,
        collection: &str,
        group: &str,
        read_only: bool,
        hide_passwords: bool,
        manage: bool,
    ) -> AppResult<()> {
        self.exec(
            "INSERT INTO collections_groups \
             (collections_uuid, groups_uuid, read_only, hide_passwords, manage) \
             VALUES (?, ?, ?, ?, ?) ON CONFLICT (collections_uuid, groups_uuid) DO UPDATE SET \
             read_only = excluded.read_only, hide_passwords = excluded.hide_passwords, \
             manage = excluded.manage",
            &[
                Val::S(collection.to_string()),
                Val::S(group.to_string()),
                Val::B(read_only),
                Val::B(hide_passwords),
                Val::B(manage),
            ],
        )
        .await?;
        Ok(())
    }
}

fn col_str(row: &[Val], idx: usize) -> String {
    row.get(idx).and_then(|v| v.as_str()).unwrap_or_default().to_string()
}

fn sqlite_value(v: &Val) -> rusqlite::types::Value {
    match v {
        Val::Null => rusqlite::types::Value::Null,
        Val::S(s) => rusqlite::types::Value::Text(s.clone()),
        Val::B(b) => rusqlite::types::Value::Integer(*b as i64),
        Val::I(i) => rusqlite::types::Value::Integer(*i),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_placeholders_are_numbered() {
        assert_eq!(
            VwDb::pg_sql("INSERT INTO t (a,b) VALUES (?,?) AND x = ?"),
            "INSERT INTO t (a,b) VALUES ($1,$2) AND x = $3"
        );
    }

    #[tokio::test]
    async fn session_is_active_checks_device_and_security_stamp() {
        let db = VwDb::connect(":memory:").await.unwrap();
        db.exec(
            "CREATE TABLE users (uuid TEXT PRIMARY KEY, security_stamp TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
        db.exec(
            "CREATE TABLE devices (uuid TEXT NOT NULL, user_uuid TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
        let uid = "11111111-1111-4111-8111-111111111111";
        let did = "22222222-2222-4222-8222-222222222222";
        db.exec(
            "INSERT INTO users (uuid, security_stamp) VALUES (?, ?)",
            &[Val::S(uid.into()), Val::S("stamp-1".into())],
        )
        .await
        .unwrap();
        db.exec(
            "INSERT INTO devices (uuid, user_uuid) VALUES (?, ?)",
            &[Val::S(did.into()), Val::S(uid.into())],
        )
        .await
        .unwrap();

        assert!(db.session_is_active(uid, did, "stamp-1").await.unwrap());
        assert!(!db.session_is_active(uid, did, "stamp-old").await.unwrap());
        assert!(!db
            .session_is_active(uid, "33333333-3333-4333-8333-333333333333", "stamp-1")
            .await
            .unwrap());
    }
}
