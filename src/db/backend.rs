//! Backend-agnostic SQL execution layer supporting SQLite (bundled `rusqlite`) and PostgreSQL
//! (`postgres` feature, pure Rust, zero OpenSSL).
//!
//! All text columns in PostgreSQL are created with `COLLATE "C"` so UTF-8 byte ordering matches
//! SQLite's default `BINARY` collation identically — guaranteeing byte-for-byte identical
//! `genesis_hash`, `events_root_xor`, `stats_root_hash`, and `nodes_root_hash` across backends.

use anyhow::{bail, Context, Result};
use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "postgres")]
use std::sync::{Arc, Condvar, Mutex};

static SAVEPOINT_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Run `f` on a thread that is guaranteed NOT to be inside a Tokio runtime context.
///
/// The synchronous `postgres` crate owns an internal Tokio runtime and calls `block_on` on every
/// connection/query, which panics if invoked on a Tokio worker or `spawn_blocking` thread.
/// Outside Tokio (e.g. dedicated OS worker threads or synchronous CLI paths) this runs `f` inline
/// with zero overhead.
pub fn run_outside_tokio<T: Send, F: FnOnce() -> T + Send>(f: F) -> T {
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|s| {
            s.spawn(f)
                .join()
                .expect("off-tokio database worker thread panicked")
        })
    } else {
        f()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageBackendKind {
    Sqlite,
    Postgres,
}

impl StorageBackendKind {
    pub fn parse(raw: &str) -> Result<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "" | "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            "postgres" | "postgresql" | "pg" => {
                #[cfg(feature = "postgres")]
                {
                    Ok(Self::Postgres)
                }
                #[cfg(not(feature = "postgres"))]
                {
                    bail!(
                        "storage backend '{raw}' requested, but this binary was compiled without the `postgres` feature"
                    );
                }
            }
            "mysql" | "mariadb" => {
                bail!(
                    "storage backend '{raw}' is not enabled in this build yet; supported backends: 'sqlite', 'postgres'"
                );
            }
            other => {
                bail!(
                    "unknown [storage] backend '{other}'; supported backends: 'sqlite', 'postgres'"
                );
            }
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    Sqlite,
    Postgres,
}

/// Unified typed SQL parameter usable on both `rusqlite` and `postgres`.
#[derive(Debug, Clone, Copy)]
pub enum SqlParam<'a> {
    Null,
    Int(i64),
    Float(f64),
    Text(&'a str),
    Bytes(&'a [u8]),
}

pub trait ToSqlParam {
    fn to_sql_param(&self) -> SqlParam<'_>;
}

impl<T: ToSqlParam + ?Sized> ToSqlParam for &T {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        (**self).to_sql_param()
    }
}

impl ToSqlParam for i64 {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        SqlParam::Int(*self)
    }
}

impl ToSqlParam for i32 {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        SqlParam::Int(*self as i64)
    }
}

impl ToSqlParam for u32 {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        SqlParam::Int(*self as i64)
    }
}

impl ToSqlParam for usize {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        SqlParam::Int((*self).min(i64::MAX as usize) as i64)
    }
}

impl ToSqlParam for f64 {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        SqlParam::Float(*self)
    }
}

impl ToSqlParam for str {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        SqlParam::Text(self)
    }
}

impl ToSqlParam for String {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        SqlParam::Text(self.as_str())
    }
}

impl ToSqlParam for [u8] {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        SqlParam::Bytes(self)
    }
}

impl ToSqlParam for Vec<u8> {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        SqlParam::Bytes(self.as_slice())
    }
}

impl<T: ToSqlParam> ToSqlParam for Option<T> {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        match self {
            Some(v) => v.to_sql_param(),
            None => SqlParam::Null,
        }
    }
}

impl ToSqlParam for SqlParam<'_> {
    #[inline]
    fn to_sql_param(&self) -> SqlParam<'_> {
        *self
    }
}

#[macro_export]
macro_rules! sql_params {
    () => {
        &[] as &[$crate::db::backend::SqlParam<'_>]
    };
    ($($x:expr),+ $(,)?) => {
        &[$($crate::db::backend::ToSqlParam::to_sql_param(&($x))),+] as &[$crate::db::backend::SqlParam<'_>]
    };
}

impl rusqlite::ToSql for SqlParam<'_> {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        use rusqlite::types::{ToSqlOutput, ValueRef};
        Ok(match *self {
            SqlParam::Null => ToSqlOutput::Borrowed(ValueRef::Null),
            SqlParam::Int(v) => ToSqlOutput::Borrowed(ValueRef::Integer(v)),
            SqlParam::Float(v) => ToSqlOutput::Borrowed(ValueRef::Real(v)),
            SqlParam::Text(s) => ToSqlOutput::Borrowed(ValueRef::Text(s.as_bytes())),
            SqlParam::Bytes(b) => ToSqlOutput::Borrowed(ValueRef::Blob(b)),
        })
    }
}

#[cfg(feature = "postgres")]
impl postgres::types::ToSql for SqlParam<'_> {
    fn to_sql(
        &self,
        ty: &postgres::types::Type,
        out: &mut postgres::types::private::BytesMut,
    ) -> std::result::Result<postgres::types::IsNull, Box<dyn std::error::Error + Sync + Send>>
    {
        use postgres::types::{IsNull, Type};
        match (self, ty) {
            (SqlParam::Null, _) => Ok(IsNull::Yes),
            (SqlParam::Int(v), &Type::INT8) => v.to_sql(ty, out),
            (SqlParam::Int(v), &Type::INT4) => {
                let v32 = (*v).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
                v32.to_sql(ty, out)
            }
            (SqlParam::Int(v), &Type::INT2) => {
                let v16 = (*v).clamp(i16::MIN as i64, i16::MAX as i64) as i16;
                v16.to_sql(ty, out)
            }
            (SqlParam::Int(v), &Type::FLOAT8) => (*v as f64).to_sql(ty, out),
            (SqlParam::Int(v), &Type::FLOAT4) => (*v as f32).to_sql(ty, out),
            (SqlParam::Float(v), &Type::FLOAT8) => v.to_sql(ty, out),
            (SqlParam::Float(v), &Type::FLOAT4) => (*v as f32).to_sql(ty, out),
            (
                SqlParam::Text(s),
                &Type::TEXT | &Type::VARCHAR | &Type::BPCHAR | &Type::NAME | &Type::UNKNOWN,
            ) => s.to_sql(ty, out),
            (SqlParam::Text(s), &Type::JSON) => s.to_sql(&Type::TEXT, out),
            (SqlParam::Bytes(b), &Type::BYTEA) => b.to_sql(ty, out),
            (other, t) => {
                Err(format!("unsupported SqlParam {other:?} for PostgreSQL type {t}").into())
            }
        }
    }

    fn accepts(_ty: &postgres::types::Type) -> bool {
        true
    }

    postgres::types::to_sql_checked!();
}

/// Convert SQLite-style numbered `?1, ?2, ...` placeholders into PostgreSQL `$1, $2, ...`
/// placeholders while leaving single-quoted string literals (`'...'`, with `''` escapes) and
/// double-quoted identifiers (`"..."`) completely untouched.
pub fn to_pg_sql(sql: &str) -> Cow<'_, str> {
    if !sql.as_bytes().contains(&b'?') {
        return Cow::Borrowed(sql);
    }
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 8);
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            out.push(b as char);
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            out.push(b as char);
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    out.push('"');
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
        } else if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
        } else if b == b'?' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            out.push('$');
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                out.push(bytes[i] as char);
                i += 1;
            }
        } else {
            // Copy UTF-8 character safely
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Cow::Owned(out)
}

/// Backend-agnostic SQL result row.
pub enum DbRow<'a> {
    Sqlite(&'a rusqlite::Row<'a>),
    #[cfg(feature = "postgres")]
    Pg(&'a postgres::Row),
}

impl<'a> DbRow<'a> {
    pub fn col_count(&self) -> usize {
        match self {
            DbRow::Sqlite(r) => r.as_ref().column_count(),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => r.len(),
        }
    }

    #[inline]
    pub fn get<T: FromSqlCol>(&self, idx: usize) -> Result<T> {
        T::from_row(self, idx)
    }

    #[inline]
    pub fn get_str(&self, idx: usize) -> Result<&str> {
        match self {
            DbRow::Sqlite(r) => Ok(r.get_ref(idx)?.as_str()?),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => Ok(r.try_get::<_, &str>(idx)?),
        }
    }

    /// Canonical byte representation of column `idx` for `compute_genesis_fingerprint` v2.
    pub fn raw_col_for_fingerprint(&self, idx: usize) -> Result<Cow<'_, [u8]>> {
        match self {
            DbRow::Sqlite(r) => match r.get_ref(idx)? {
                rusqlite::types::ValueRef::Text(t) => Ok(Cow::Borrowed(t)),
                rusqlite::types::ValueRef::Blob(b) => Ok(Cow::Borrowed(b)),
                rusqlite::types::ValueRef::Integer(v) => Ok(Cow::Owned(v.to_string().into_bytes())),
                rusqlite::types::ValueRef::Real(v) => Ok(Cow::Owned(v.to_string().into_bytes())),
                rusqlite::types::ValueRef::Null => Ok(Cow::Borrowed(b"")),
            },
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => {
                use postgres::types::Type;
                let ty = r.columns()[idx].type_();
                match *ty {
                    Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME => {
                        match r.try_get::<_, Option<&str>>(idx)? {
                            Some(s) => Ok(Cow::Borrowed(s.as_bytes())),
                            None => Ok(Cow::Borrowed(b"")),
                        }
                    }
                    Type::INT8 => match r.try_get::<_, Option<i64>>(idx)? {
                        Some(v) => Ok(Cow::Owned(v.to_string().into_bytes())),
                        None => Ok(Cow::Borrowed(b"")),
                    },
                    Type::INT4 => match r.try_get::<_, Option<i32>>(idx)? {
                        Some(v) => Ok(Cow::Owned(v.to_string().into_bytes())),
                        None => Ok(Cow::Borrowed(b"")),
                    },
                    Type::INT2 => match r.try_get::<_, Option<i16>>(idx)? {
                        Some(v) => Ok(Cow::Owned(v.to_string().into_bytes())),
                        None => Ok(Cow::Borrowed(b"")),
                    },
                    Type::FLOAT8 => match r.try_get::<_, Option<f64>>(idx)? {
                        Some(v) => Ok(Cow::Owned(v.to_string().into_bytes())),
                        None => Ok(Cow::Borrowed(b"")),
                    },
                    Type::BYTEA => match r.try_get::<_, Option<&[u8]>>(idx)? {
                        Some(b) => Ok(Cow::Borrowed(b)),
                        None => Ok(Cow::Borrowed(b"")),
                    },
                    _ => bail!("unsupported PostgreSQL column type {ty} in fingerprint at col {idx}"),
                }
            }
        }
    }
}

pub trait FromSqlCol: Sized {
    fn from_row(row: &DbRow<'_>, idx: usize) -> Result<Self>;
}

impl FromSqlCol for String {
    fn from_row(row: &DbRow<'_>, idx: usize) -> Result<Self> {
        match row {
            DbRow::Sqlite(r) => Ok(r.get(idx)?),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => Ok(r.try_get(idx)?),
        }
    }
}

impl FromSqlCol for Option<String> {
    fn from_row(row: &DbRow<'_>, idx: usize) -> Result<Self> {
        match row {
            DbRow::Sqlite(r) => Ok(r.get(idx)?),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => Ok(r.try_get(idx)?),
        }
    }
}

impl FromSqlCol for i64 {
    fn from_row(row: &DbRow<'_>, idx: usize) -> Result<Self> {
        match row {
            DbRow::Sqlite(r) => Ok(r.get(idx)?),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => {
                use postgres::types::Type;
                match *r.columns()[idx].type_() {
                    Type::INT8 => Ok(r.try_get::<_, i64>(idx)?),
                    Type::INT4 => Ok(i64::from(r.try_get::<_, i32>(idx)?)),
                    Type::INT2 => Ok(i64::from(r.try_get::<_, i16>(idx)?)),
                    ref other => bail!("cannot decode PostgreSQL {other} as i64 at col {idx}"),
                }
            }
        }
    }
}

impl FromSqlCol for Option<i64> {
    fn from_row(row: &DbRow<'_>, idx: usize) -> Result<Self> {
        match row {
            DbRow::Sqlite(r) => Ok(r.get(idx)?),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => {
                use postgres::types::Type;
                match *r.columns()[idx].type_() {
                    Type::INT8 => Ok(r.try_get::<_, Option<i64>>(idx)?),
                    Type::INT4 => Ok(r.try_get::<_, Option<i32>>(idx)?.map(i64::from)),
                    Type::INT2 => Ok(r.try_get::<_, Option<i16>>(idx)?.map(i64::from)),
                    ref other => {
                        bail!("cannot decode PostgreSQL {other} as Option<i64> at col {idx}")
                    }
                }
            }
        }
    }
}

impl FromSqlCol for f64 {
    fn from_row(row: &DbRow<'_>, idx: usize) -> Result<Self> {
        match row {
            DbRow::Sqlite(r) => Ok(r.get(idx)?),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => {
                use postgres::types::Type;
                match *r.columns()[idx].type_() {
                    Type::FLOAT8 => Ok(r.try_get::<_, f64>(idx)?),
                    Type::FLOAT4 => Ok(f64::from(r.try_get::<_, f32>(idx)?)),
                    Type::INT8 => Ok(r.try_get::<_, i64>(idx)? as f64),
                    Type::INT4 => Ok(f64::from(r.try_get::<_, i32>(idx)?)),
                    ref other => bail!("cannot decode PostgreSQL {other} as f64 at col {idx}"),
                }
            }
        }
    }
}

impl FromSqlCol for Option<f64> {
    fn from_row(row: &DbRow<'_>, idx: usize) -> Result<Self> {
        match row {
            DbRow::Sqlite(r) => Ok(r.get(idx)?),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => {
                use postgres::types::Type;
                match *r.columns()[idx].type_() {
                    Type::FLOAT8 => Ok(r.try_get::<_, Option<f64>>(idx)?),
                    Type::FLOAT4 => Ok(r.try_get::<_, Option<f32>>(idx)?.map(f64::from)),
                    Type::INT8 => Ok(r.try_get::<_, Option<i64>>(idx)?.map(|v| v as f64)),
                    ref other => {
                        bail!("cannot decode PostgreSQL {other} as Option<f64> at col {idx}")
                    }
                }
            }
        }
    }
}

impl FromSqlCol for Vec<u8> {
    fn from_row(row: &DbRow<'_>, idx: usize) -> Result<Self> {
        match row {
            DbRow::Sqlite(r) => Ok(r.get(idx)?),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => Ok(r.try_get(idx)?),
        }
    }
}

impl FromSqlCol for Option<Vec<u8>> {
    fn from_row(row: &DbRow<'_>, idx: usize) -> Result<Self> {
        match row {
            DbRow::Sqlite(r) => Ok(r.get(idx)?),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => Ok(r.try_get(idx)?),
        }
    }
}

impl FromSqlCol for bool {
    fn from_row(row: &DbRow<'_>, idx: usize) -> Result<Self> {
        match row {
            DbRow::Sqlite(r) => Ok(r.get::<_, i64>(idx)? != 0),
            #[cfg(feature = "postgres")]
            DbRow::Pg(r) => {
                use postgres::types::Type;
                match *r.columns()[idx].type_() {
                    Type::BOOL => Ok(r.try_get::<_, bool>(idx)?),
                    Type::INT8 => Ok(r.try_get::<_, i64>(idx)? != 0),
                    Type::INT4 => Ok(r.try_get::<_, i32>(idx)? != 0),
                    ref other => bail!("cannot decode PostgreSQL {other} as bool at col {idx}"),
                }
            }
        }
    }
}

/// Object-safe low-level SQL connection/transaction trait implemented by SQLite and PostgreSQL.
pub trait DbConn {
    fn dialect(&self) -> SqlDialect;
    fn execute(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<u64>;
    fn execute_batch(&self, sql: &str) -> Result<()>;
    fn query_opt_raw(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
        f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
    ) -> Result<bool>;
    /// Fetch rows and invoke `f` on each row. Re-entrant queries inside `f` are safe on all backends.
    fn query_each_raw(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
        f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
    ) -> Result<()>;
    /// Stream large result sets row-by-row with O(1) memory (callers must not execute nested queries
    /// on the same connection inside `f`).
    fn query_stream_raw(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
        f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
    ) -> Result<()>;
    /// Execute `f` inside an atomic transaction (or nested SAVEPOINT if already in a transaction).
    fn with_tx_raw(&self, f: &mut dyn FnMut(&dyn DbConn) -> Result<()>) -> Result<()>;
    /// Execute `f` inside a repeatable-read MVCC snapshot so multiple read queries observe an
    /// identical point-in-time state (SQLite WAL read transaction; PostgreSQL `REPEATABLE READ READ ONLY`).
    fn with_read_snapshot_raw(&self, f: &mut dyn FnMut(&dyn DbConn) -> Result<()>) -> Result<()> {
        self.with_tx_raw(f)
    }
}

/// Ergonomic typed query & transaction helpers on any `DbConn` (including `&dyn DbConn`).
pub trait DbConnExt: DbConn {
    fn query_opt<T, F>(&self, sql: &str, params: &[SqlParam<'_>], mut f: F) -> Result<Option<T>>
    where
        F: FnMut(&DbRow<'_>) -> Result<T>,
    {
        let mut slot: Option<T> = None;
        let found = self.query_opt_raw(sql, params, &mut |r| {
            slot = Some(f(r)?);
            Ok(())
        })?;
        Ok(if found { slot } else { None })
    }

    fn query_row<T, F>(&self, sql: &str, params: &[SqlParam<'_>], f: F) -> Result<T>
    where
        F: FnMut(&DbRow<'_>) -> Result<T>,
    {
        self.query_opt(sql, params, f)?
            .context("SQL query returned no rows")
    }

    fn query_each<F>(&self, sql: &str, params: &[SqlParam<'_>], mut f: F) -> Result<()>
    where
        F: FnMut(&DbRow<'_>) -> Result<()>,
    {
        self.query_each_raw(sql, params, &mut f)
    }

    fn query_stream<F>(&self, sql: &str, params: &[SqlParam<'_>], mut f: F) -> Result<()>
    where
        F: FnMut(&DbRow<'_>) -> Result<()>,
    {
        self.query_stream_raw(sql, params, &mut f)
    }

    fn query_collect<T, F>(&self, sql: &str, params: &[SqlParam<'_>], mut f: F) -> Result<Vec<T>>
    where
        F: FnMut(&DbRow<'_>) -> Result<T>,
    {
        let mut out = Vec::new();
        self.query_each_raw(sql, params, &mut |r| {
            out.push(f(r)?);
            Ok(())
        })?;
        Ok(out)
    }

    fn with_tx<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&dyn DbConn) -> Result<T>,
    {
        let mut f_opt = Some(f);
        let mut out: Option<T> = None;
        self.with_tx_raw(&mut |tx| {
            let func = f_opt.take().expect("with_tx closure called once");
            out = Some(func(tx)?);
            Ok(())
        })?;
        out.context("transaction closure produced no result")
    }

    fn with_read_snapshot<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&dyn DbConn) -> Result<T>,
    {
        let mut f_opt = Some(f);
        let mut out: Option<T> = None;
        self.with_read_snapshot_raw(&mut |tx| {
            let func = f_opt
                .take()
                .expect("with_read_snapshot closure called once");
            out = Some(func(tx)?);
            Ok(())
        })?;
        out.context("read-snapshot closure produced no result")
    }
}

impl<C: DbConn + ?Sized> DbConnExt for C {}

// ---------------------------------------------------------------------------
// SQLite (`rusqlite`) implementation
// ---------------------------------------------------------------------------

fn sqlite_execute(conn: &rusqlite::Connection, sql: &str, params: &[SqlParam<'_>]) -> Result<u64> {
    let mut stmt = conn.prepare_cached(sql)?;
    let n = stmt.execute(rusqlite::params_from_iter(params.iter()))?;
    Ok(n as u64)
}

fn sqlite_query_opt(
    conn: &rusqlite::Connection,
    sql: &str,
    params: &[SqlParam<'_>],
    f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
) -> Result<bool> {
    let mut stmt = conn.prepare_cached(sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;
    if let Some(row) = rows.next()? {
        f(&DbRow::Sqlite(row))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn sqlite_query_each(
    conn: &rusqlite::Connection,
    sql: &str,
    params: &[SqlParam<'_>],
    f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
) -> Result<()> {
    let mut stmt = conn.prepare_cached(sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;
    while let Some(row) = rows.next()? {
        f(&DbRow::Sqlite(row))?;
    }
    Ok(())
}

fn sqlite_savepoint(
    conn: &rusqlite::Connection,
    f: &mut dyn FnMut(&dyn DbConn) -> Result<()>,
) -> Result<()> {
    let sp = format!("bsb_sp_{}", SAVEPOINT_COUNTER.fetch_add(1, Ordering::Relaxed));
    conn.execute_batch(&format!("SAVEPOINT {sp};"))?;
    match f(conn) {
        Ok(()) => {
            conn.execute_batch(&format!("RELEASE SAVEPOINT {sp};"))?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch(&format!(
                "ROLLBACK TO SAVEPOINT {sp}; RELEASE SAVEPOINT {sp};"
            ));
            Err(e)
        }
    }
}

impl DbConn for rusqlite::Connection {
    fn dialect(&self) -> SqlDialect {
        SqlDialect::Sqlite
    }

    fn execute(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<u64> {
        sqlite_execute(self, sql, params)
    }

    fn execute_batch(&self, sql: &str) -> Result<()> {
        self.execute_batch(sql)?;
        Ok(())
    }

    fn query_opt_raw(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
        f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
    ) -> Result<bool> {
        sqlite_query_opt(self, sql, params, f)
    }

    fn query_each_raw(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
        f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
    ) -> Result<()> {
        sqlite_query_each(self, sql, params, f)
    }

    fn query_stream_raw(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
        f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
    ) -> Result<()> {
        sqlite_query_each(self, sql, params, f)
    }

    fn with_tx_raw(&self, f: &mut dyn FnMut(&dyn DbConn) -> Result<()>) -> Result<()> {
        if self.is_autocommit() {
            let tx = self.unchecked_transaction()?;
            f(&tx)?;
            tx.commit()?;
            Ok(())
        } else {
            sqlite_savepoint(self, f)
        }
    }
}

impl DbConn for rusqlite::Transaction<'_> {
    fn dialect(&self) -> SqlDialect {
        SqlDialect::Sqlite
    }

    fn execute(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<u64> {
        sqlite_execute(self, sql, params)
    }

    fn execute_batch(&self, sql: &str) -> Result<()> {
        (**self).execute_batch(sql)?;
        Ok(())
    }

    fn query_opt_raw(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
        f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
    ) -> Result<bool> {
        sqlite_query_opt(self, sql, params, f)
    }

    fn query_each_raw(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
        f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
    ) -> Result<()> {
        sqlite_query_each(self, sql, params, f)
    }

    fn query_stream_raw(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
        f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
    ) -> Result<()> {
        sqlite_query_each(self, sql, params, f)
    }

    fn with_tx_raw(&self, f: &mut dyn FnMut(&dyn DbConn) -> Result<()>) -> Result<()> {
        sqlite_savepoint(self, f)
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL (`postgres` feature, pure Rust, zero OpenSSL)
// ---------------------------------------------------------------------------

#[cfg(feature = "postgres")]
pub mod pg {
    use super::*;
    use postgres::fallible_iterator::FallibleIterator;
    use postgres::{Client, NoTls, Statement, Transaction};
    use std::collections::HashMap;
    use std::error::Error as StdError;

    const MAX_PG_CACHED_STMTS: usize = 256;
    const MAX_PG_CACHEABLE_SQL_LEN: usize = 2048;

    fn is_reconnectable_pg_err(err: &postgres::Error) -> bool {
        if err.is_closed() {
            return true;
        }
        if let Some(code) = err.code() {
            if matches!(
                code.code(),
                "08000" | "08001" | "08003" | "08004" | "08006" | "57P01" | "57P02" | "57P03"
            ) {
                return true;
            }
        }
        let mut src: Option<&(dyn StdError + 'static)> = err.source();
        while let Some(s) = src {
            if s.is::<std::io::Error>() {
                return true;
            }
            src = s.source();
        }
        false
    }

    struct PgSession {
        client: Client,
        stmts: HashMap<String, Statement>,
    }

    impl PgSession {
        fn connect(url: &str) -> Result<Self> {
            let client = Client::connect(url, NoTls)
                .with_context(|| "failed to connect to PostgreSQL server")?;
            Ok(Self {
                client,
                stmts: HashMap::with_capacity(64),
            })
        }

        fn reconnect(&mut self, url: &str) -> Result<()> {
            self.stmts.clear();
            self.client = Client::connect(url, NoTls)
                .with_context(|| "failed to reconnect to PostgreSQL server")?;
            Ok(())
        }

        fn prepare_cached(
            &mut self,
            pg_sql: &str,
        ) -> std::result::Result<Option<Statement>, postgres::Error> {
            if pg_sql.len() > MAX_PG_CACHEABLE_SQL_LEN {
                return Ok(None);
            }
            if let Some(st) = self.stmts.get(pg_sql) {
                return Ok(Some(st.clone()));
            }
            let st = self.client.prepare(pg_sql)?;
            if self.stmts.len() >= MAX_PG_CACHED_STMTS {
                self.stmts.clear();
            }
            self.stmts.insert(pg_sql.to_string(), st.clone());
            Ok(Some(st))
        }
    }

    fn prepare_cached_tx(
        tx: &mut Transaction<'_>,
        stmts: &mut HashMap<String, Statement>,
        pg_sql: &str,
    ) -> std::result::Result<Option<Statement>, postgres::Error> {
        if pg_sql.len() > MAX_PG_CACHEABLE_SQL_LEN {
            return Ok(None);
        }
        if let Some(st) = stmts.get(pg_sql) {
            return Ok(Some(st.clone()));
        }
        let st = tx.prepare(pg_sql)?;
        if stmts.len() >= MAX_PG_CACHED_STMTS {
            stmts.clear();
        }
        stmts.insert(pg_sql.to_string(), st.clone());
        Ok(Some(st))
    }

    pub struct PgConn {
        url: String,
        session: Mutex<PgSession>,
    }

    impl PgConn {
        pub fn connect(url: &str) -> Result<Self> {
            let url = url.trim();
            if url.is_empty() {
                bail!("[storage] backend = 'postgres' requires a non-empty [storage] url");
            }
            let session = PgSession::connect(url)?;
            Ok(Self {
                url: url.to_string(),
                session: Mutex::new(session),
            })
        }

        fn with_retry<T>(
            &self,
            mut op: impl FnMut(&mut PgSession) -> std::result::Result<T, postgres::Error>,
        ) -> Result<T> {
            let mut sess = self.session.lock().unwrap_or_else(|e| e.into_inner());
            if sess.client.is_closed() {
                sess.reconnect(&self.url)?;
            }
            match op(&mut sess) {
                Ok(v) => Ok(v),
                Err(e) if is_reconnectable_pg_err(&e) || sess.client.is_closed() => {
                    sess.reconnect(&self.url)?;
                    Ok(op(&mut sess)?)
                }
                Err(e) => Err(e.into()),
            }
        }
    }

    struct PgTxState<'a, 'b> {
        tx: Transaction<'a>,
        stmts: &'b mut HashMap<String, Statement>,
    }

    pub struct PgTxConn<'a, 'b> {
        state: Mutex<PgTxState<'a, 'b>>,
    }

    fn to_pg_refs<'a>(params: &'a [SqlParam<'a>]) -> Vec<&'a (dyn postgres::types::ToSql + Sync)> {
        params
            .iter()
            .map(|p| p as &(dyn postgres::types::ToSql + Sync))
            .collect()
    }

    enum TxRunErr {
        Begin(postgres::Error),
        Body(anyhow::Error),
        Commit(postgres::Error),
    }

    fn run_pg_tx_once(
        sess: &mut PgSession,
        read_snapshot: bool,
        f: &mut dyn FnMut(&dyn DbConn) -> Result<()>,
    ) -> std::result::Result<(), TxRunErr> {
        let PgSession { client, stmts } = sess;
        let mut tx = client.transaction().map_err(TxRunErr::Begin)?;
        if read_snapshot {
            tx.batch_execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .map_err(TxRunErr::Begin)?;
        }
        let wrapper = PgTxConn {
            state: Mutex::new(PgTxState { tx, stmts }),
        };
        f(&wrapper).map_err(TxRunErr::Body)?;
        let tx = wrapper
            .state
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .tx;
        tx.commit().map_err(TxRunErr::Commit)?;
        Ok(())
    }

    impl DbConn for PgConn {
        fn dialect(&self) -> SqlDialect {
            SqlDialect::Postgres
        }

        fn execute(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<u64> {
            let pg_sql = to_pg_sql(sql);
            let refs = to_pg_refs(params);
            self.with_retry(|sess| match sess.prepare_cached(pg_sql.as_ref())? {
                Some(st) => sess.client.execute(&st, &refs),
                None => sess.client.execute(pg_sql.as_ref(), &refs),
            })
        }

        fn execute_batch(&self, sql: &str) -> Result<()> {
            self.with_retry(|sess| sess.client.batch_execute(sql))
        }

        fn query_opt_raw(
            &self,
            sql: &str,
            params: &[SqlParam<'_>],
            f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
        ) -> Result<bool> {
            let pg_sql = to_pg_sql(sql);
            let refs = to_pg_refs(params);
            let row_opt = self.with_retry(|sess| match sess.prepare_cached(pg_sql.as_ref())? {
                Some(st) => sess.client.query_opt(&st, &refs),
                None => sess.client.query_opt(pg_sql.as_ref(), &refs),
            })?;
            if let Some(row) = row_opt {
                f(&DbRow::Pg(&row))?;
                Ok(true)
            } else {
                Ok(false)
            }
        }

        fn query_each_raw(
            &self,
            sql: &str,
            params: &[SqlParam<'_>],
            f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
        ) -> Result<()> {
            let pg_sql = to_pg_sql(sql);
            let refs = to_pg_refs(params);
            // Release Mutex BEFORE invoking `f` so re-entrant queries on `self` never deadlock.
            let rows = self.with_retry(|sess| match sess.prepare_cached(pg_sql.as_ref())? {
                Some(st) => sess.client.query(&st, &refs),
                None => sess.client.query(pg_sql.as_ref(), &refs),
            })?;
            for row in &rows {
                f(&DbRow::Pg(row))?;
            }
            Ok(())
        }

        fn query_stream_raw(
            &self,
            sql: &str,
            params: &[SqlParam<'_>],
            f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
        ) -> Result<()> {
            enum StreamOnce {
                Done,
                Retryable(postgres::Error),
                Fatal(anyhow::Error),
            }
            fn stream_once(
                sess: &mut PgSession,
                pg_sql: &str,
                params: &[SqlParam<'_>],
                f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
            ) -> StreamOnce {
                let st_opt = match sess.prepare_cached(pg_sql) {
                    Ok(s) => s,
                    Err(e) if is_reconnectable_pg_err(&e) => return StreamOnce::Retryable(e),
                    Err(e) => return StreamOnce::Fatal(e.into()),
                };
                let mut iter = match match &st_opt {
                    Some(st) => sess.client.query_raw(st, params.iter()),
                    None => sess.client.query_raw(pg_sql, params.iter()),
                } {
                    Ok(it) => it,
                    Err(e) if is_reconnectable_pg_err(&e) => return StreamOnce::Retryable(e),
                    Err(e) => return StreamOnce::Fatal(e.into()),
                };
                let mut yielded = false;
                loop {
                    match iter.next() {
                        Ok(Some(row)) => {
                            yielded = true;
                            if let Err(e) = f(&DbRow::Pg(&row)) {
                                return StreamOnce::Fatal(e);
                            }
                        }
                        Ok(None) => return StreamOnce::Done,
                        Err(e) if !yielded && is_reconnectable_pg_err(&e) => {
                            return StreamOnce::Retryable(e);
                        }
                        Err(e) => return StreamOnce::Fatal(e.into()),
                    }
                }
            }

            let pg_sql = to_pg_sql(sql);
            let mut sess = self.session.lock().unwrap_or_else(|e| e.into_inner());
            if sess.client.is_closed() {
                sess.reconnect(&self.url)?;
            }
            match stream_once(&mut sess, pg_sql.as_ref(), params, f) {
                StreamOnce::Done => Ok(()),
                StreamOnce::Retryable(_) => {
                    sess.reconnect(&self.url)?;
                    match stream_once(&mut sess, pg_sql.as_ref(), params, f) {
                        StreamOnce::Done => Ok(()),
                        StreamOnce::Retryable(e) => Err(e.into()),
                        StreamOnce::Fatal(e) => Err(e),
                    }
                }
                StreamOnce::Fatal(e) => Err(e),
            }
        }

        fn with_tx_raw(&self, f: &mut dyn FnMut(&dyn DbConn) -> Result<()>) -> Result<()> {
            let mut sess = self.session.lock().unwrap_or_else(|e| e.into_inner());
            if sess.client.is_closed() {
                sess.reconnect(&self.url)?;
            }
            match run_pg_tx_once(&mut sess, false, f) {
                Ok(()) => Ok(()),
                Err(TxRunErr::Begin(e))
                    if is_reconnectable_pg_err(&e) || sess.client.is_closed() =>
                {
                    sess.reconnect(&self.url)?;
                    match run_pg_tx_once(&mut sess, false, f) {
                        Ok(()) => Ok(()),
                        Err(TxRunErr::Begin(e2)) => Err(e2.into()),
                        Err(TxRunErr::Body(e2)) => {
                            if sess.client.is_closed() {
                                sess.stmts.clear();
                            }
                            Err(e2)
                        }
                        Err(TxRunErr::Commit(e2)) => {
                            if is_reconnectable_pg_err(&e2) || sess.client.is_closed() {
                                sess.stmts.clear();
                            }
                            Err(e2.into())
                        }
                    }
                }
                Err(TxRunErr::Begin(e)) => Err(e.into()),
                Err(TxRunErr::Body(e)) => {
                    if sess.client.is_closed() {
                        sess.stmts.clear();
                    }
                    Err(e)
                }
                Err(TxRunErr::Commit(e)) => {
                    if is_reconnectable_pg_err(&e) || sess.client.is_closed() {
                        sess.stmts.clear();
                    }
                    Err(e.into())
                }
            }
        }

        fn with_read_snapshot_raw(
            &self,
            f: &mut dyn FnMut(&dyn DbConn) -> Result<()>,
        ) -> Result<()> {
            let mut sess = self.session.lock().unwrap_or_else(|e| e.into_inner());
            if sess.client.is_closed() {
                sess.reconnect(&self.url)?;
            }
            match run_pg_tx_once(&mut sess, true, f) {
                Ok(()) => Ok(()),
                Err(TxRunErr::Begin(e))
                    if is_reconnectable_pg_err(&e) || sess.client.is_closed() =>
                {
                    sess.reconnect(&self.url)?;
                    match run_pg_tx_once(&mut sess, true, f) {
                        Ok(()) => Ok(()),
                        Err(TxRunErr::Begin(e2)) => Err(e2.into()),
                        Err(TxRunErr::Body(e2)) => {
                            if sess.client.is_closed() {
                                sess.stmts.clear();
                            }
                            Err(e2)
                        }
                        Err(TxRunErr::Commit(e2)) => {
                            if is_reconnectable_pg_err(&e2) || sess.client.is_closed() {
                                sess.stmts.clear();
                            }
                            Err(e2.into())
                        }
                    }
                }
                Err(TxRunErr::Begin(e)) => Err(e.into()),
                Err(TxRunErr::Body(e)) => {
                    if sess.client.is_closed() {
                        sess.stmts.clear();
                    }
                    Err(e)
                }
                Err(TxRunErr::Commit(e)) => {
                    if is_reconnectable_pg_err(&e) || sess.client.is_closed() {
                        sess.stmts.clear();
                    }
                    Err(e.into())
                }
            }
        }
    }

    impl DbConn for PgTxConn<'_, '_> {
        fn dialect(&self) -> SqlDialect {
            SqlDialect::Postgres
        }

        fn execute(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<u64> {
            let pg_sql = to_pg_sql(sql);
            let refs = to_pg_refs(params);
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let PgTxState { tx, stmts } = &mut *g;
            let n = match prepare_cached_tx(tx, stmts, pg_sql.as_ref())? {
                Some(st) => tx.execute(&st, &refs)?,
                None => tx.execute(pg_sql.as_ref(), &refs)?,
            };
            Ok(n)
        }

        fn execute_batch(&self, sql: &str) -> Result<()> {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.tx.batch_execute(sql)?;
            Ok(())
        }

        fn query_opt_raw(
            &self,
            sql: &str,
            params: &[SqlParam<'_>],
            f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
        ) -> Result<bool> {
            let pg_sql = to_pg_sql(sql);
            let refs = to_pg_refs(params);
            let row_opt = {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let PgTxState { tx, stmts } = &mut *g;
                match prepare_cached_tx(tx, stmts, pg_sql.as_ref())? {
                    Some(st) => tx.query_opt(&st, &refs)?,
                    None => tx.query_opt(pg_sql.as_ref(), &refs)?,
                }
            };
            if let Some(row) = row_opt {
                f(&DbRow::Pg(&row))?;
                Ok(true)
            } else {
                Ok(false)
            }
        }

        fn query_each_raw(
            &self,
            sql: &str,
            params: &[SqlParam<'_>],
            f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
        ) -> Result<()> {
            let pg_sql = to_pg_sql(sql);
            let refs = to_pg_refs(params);
            let rows = {
                let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let PgTxState { tx, stmts } = &mut *g;
                match prepare_cached_tx(tx, stmts, pg_sql.as_ref())? {
                    Some(st) => tx.query(&st, &refs)?,
                    None => tx.query(pg_sql.as_ref(), &refs)?,
                }
            };
            for row in &rows {
                f(&DbRow::Pg(row))?;
            }
            Ok(())
        }

        fn query_stream_raw(
            &self,
            sql: &str,
            params: &[SqlParam<'_>],
            f: &mut dyn FnMut(&DbRow<'_>) -> Result<()>,
        ) -> Result<()> {
            let pg_sql = to_pg_sql(sql);
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let PgTxState { tx, stmts } = &mut *g;
            let st_opt = prepare_cached_tx(tx, stmts, pg_sql.as_ref())?;
            let mut iter = match &st_opt {
                Some(st) => tx.query_raw(st, params.iter())?,
                None => tx.query_raw(pg_sql.as_ref(), params.iter())?,
            };
            while let Some(row) = iter.next()? {
                f(&DbRow::Pg(&row))?;
            }
            Ok(())
        }

        fn with_tx_raw(&self, f: &mut dyn FnMut(&dyn DbConn) -> Result<()>) -> Result<()> {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let PgTxState { tx, stmts } = &mut *g;
            let sp = tx.transaction()?;
            let wrapper = PgTxConn {
                state: Mutex::new(PgTxState { tx: sp, stmts }),
            };
            f(&wrapper)?;
            let sp = wrapper
                .state
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .tx;
            sp.commit()?;
            Ok(())
        }
    }

    type PgJob = Box<dyn FnOnce(&dyn DbConn) + Send + 'static>;

    struct PgQueue {
        state: Mutex<(std::collections::VecDeque<PgJob>, bool)>,
        cv: Condvar,
    }

    /// Pool of persistent PostgreSQL connections backed by dedicated non-Tokio OS worker threads
    /// (so `postgres::Client`'s internal runtime never collides with Tokio worker/blocking threads).
    pub struct PostgresPool {
        queue: Arc<PgQueue>,
        idle: Arc<std::sync::atomic::AtomicUsize>,
        workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
    }

    impl Drop for PostgresPool {
        fn drop(&mut self) {
            {
                let mut g = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
                g.1 = true;
            }
            self.queue.cv.notify_all();
            let handles = std::mem::take(
                &mut *self.workers.lock().unwrap_or_else(|e| e.into_inner()),
            );
            let me = std::thread::current().id();
            for h in handles {
                if h.thread().id() != me {
                    let _ = h.join();
                }
            }
        }
    }

    impl PostgresPool {
        pub fn open(url: &str, size: usize) -> Result<Self> {
            let size = size.max(2);
            let conns: Vec<PgConn> = super::run_outside_tokio(|| {
                let mut out = Vec::with_capacity(size);
                for _ in 0..size {
                    out.push(PgConn::connect(url)?);
                }
                Ok::<_, anyhow::Error>(out)
            })?;

            let queue = Arc::new(PgQueue {
                state: Mutex::new((std::collections::VecDeque::new(), false)),
                cv: Condvar::new(),
            });
            let idle = Arc::new(std::sync::atomic::AtomicUsize::new(size));
            let mut workers = Vec::with_capacity(size);
            for (idx, conn) in conns.into_iter().enumerate() {
                let q = queue.clone();
                let idle_c = idle.clone();
                let h = std::thread::Builder::new()
                    .name(format!("bsb-pg-read-{idx}"))
                    .spawn(move || loop {
                        let job = {
                            let mut g = q.state.lock().unwrap_or_else(|e| e.into_inner());
                            while g.0.is_empty() && !g.1 {
                                g = q.cv.wait(g).unwrap_or_else(|e| e.into_inner());
                            }
                            match g.0.pop_front() {
                                Some(j) => j,
                                None => break,
                            }
                        };
                        idle_c.fetch_sub(1, Ordering::Relaxed);
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            job(&conn);
                        }));
                        idle_c.fetch_add(1, Ordering::Relaxed);
                    })?;
                workers.push(h);
            }

            Ok(Self {
                queue,
                idle,
                workers: Mutex::new(workers),
            })
        }

        pub async fn with_db<F, R>(&self, f: F) -> Result<R>
        where
            F: FnOnce(&dyn DbConn) -> Result<R> + Send + 'static,
            R: Send + 'static,
        {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let job: PgJob = Box::new(move |conn: &dyn DbConn| {
                let _ = tx.send(f(conn));
            });
            {
                let mut g = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
                if g.1 {
                    bail!("postgres read pool is closed");
                }
                g.0.push_back(job);
            }
            self.queue.cv.notify_one();
            match rx.await {
                Ok(out) => out,
                Err(_) => Err(anyhow::anyhow!("postgres read worker panicked or shut down")),
            }
        }

        pub fn with_db_sync<F, R>(&self, f: F) -> Result<R>
        where
            F: FnOnce(&dyn DbConn) -> Result<R> + Send + 'static,
            R: Send + 'static,
        {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let job: PgJob = Box::new(move |conn: &dyn DbConn| {
                let _ = tx.send(f(conn));
            });
            {
                let mut g = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
                if g.1 {
                    bail!("postgres read pool is closed");
                }
                g.0.push_back(job);
            }
            self.queue.cv.notify_one();
            match rx.recv() {
                Ok(out) => out,
                Err(_) => Err(anyhow::anyhow!("postgres read worker panicked or shut down")),
            }
        }

        pub fn idle_count(&self) -> usize {
            self.idle.load(Ordering::Relaxed)
        }
    }

    /// Initialize the full PostgreSQL schema using explicit `TEXT COLLATE "C"` binary byte
    /// ordering on every text column so query ordering and all four cryptographic roots match
    /// SQLite identically regardless of server locale.
    /// The oldest PostgreSQL major version this program works with.
    pub const MIN_POSTGRES_MAJOR: i64 = 18;

    fn require_supported_server(conn: &PgConn) -> Result<()> {
        let found: i64 = conn.query_row(
            "SELECT CAST(current_setting('server_version_num') AS BIGINT)",
            sql_params![],
            |r| r.get(0),
        )?;
        check_server_version(found)
    }

    /// `version_num` as PostgreSQL reports it: 180007 is 18.7.
    pub(crate) fn check_server_version(version_num: i64) -> Result<()> {
        let major = version_num / 10_000;
        anyhow::ensure!(
            major >= MIN_POSTGRES_MAJOR,
            "PostgreSQL {major} is too old: bsb-mesh needs PostgreSQL {MIN_POSTGRES_MAJOR} or newer. \
             Nothing was changed. Move the database first: see section 1.4 of \
             docs/DEPLOYMENT.md"
        );
        Ok(())
    }

    #[cfg(test)]
    #[test]
    fn only_supported_postgresql_versions_are_accepted() {
        assert!(check_server_version(180_000).is_ok() && check_server_version(190_002).is_ok());
        let refused = check_server_version(170_006).unwrap_err().to_string();
        assert!(refused.contains("PostgreSQL 17 is too old"), "{refused}");
    }

    pub fn init_postgres_schema(conn: &PgConn) -> Result<()> {
        require_supported_server(conn)?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT COLLATE "C" PRIMARY KEY,
                value TEXT COLLATE "C" NOT NULL
            );

            DROP INDEX IF EXISTS idx_gen_vid;
            DROP INDEX IF EXISTS idx_gen_legacy_user;

            CREATE TABLE IF NOT EXISTS genesis_lock_categories (
                scope TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili',
                video_id TEXT COLLATE "C" NOT NULL,
                category TEXT COLLATE "C" NOT NULL,
                action_type TEXT COLLATE "C" NOT NULL DEFAULT 'skip',
                reason TEXT COLLATE "C" NOT NULL DEFAULT '',
                service TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili',
                PRIMARY KEY (scope, video_id, category, action_type, service)
            );
            CREATE INDEX IF NOT EXISTS idx_glc_video ON genesis_lock_categories(video_id);

            CREATE TABLE IF NOT EXISTS lock_category_hashes (
                video_id TEXT COLLATE "C" PRIMARY KEY,
                hash_full TEXT COLLATE "C" NOT NULL,
                hash_prefix4 TEXT COLLATE "C" NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_lock_hash4 ON lock_category_hashes(hash_prefix4);

            CREATE TABLE IF NOT EXISTS genesis_vip_users (
                scope TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili',
                legacy_user_id TEXT COLLATE "C" NOT NULL,
                PRIMARY KEY (scope, legacy_user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_gvip_uid ON genesis_vip_users(legacy_user_id);

            CREATE TABLE IF NOT EXISTS keys (
                key_id TEXT COLLATE "C" PRIMARY KEY,
                suite BIGINT NOT NULL,
                pubkey BYTEA NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                ingest_seq BIGSERIAL PRIMARY KEY,
                event_id TEXT COLLATE "C" NOT NULL UNIQUE,
                v BIGINT NOT NULL,
                kind TEXT COLLATE "C" NOT NULL,
                origin TEXT COLLATE "C" NOT NULL,
                author TEXT COLLATE "C" NOT NULL,
                created_at BIGINT NOT NULL,
                received_at BIGINT NOT NULL DEFAULT 0,
                bucket4 TEXT COLLATE "C" NOT NULL DEFAULT '',
                payload_json TEXT COLLATE "C" NOT NULL,
                pow_nonce BIGINT NOT NULL,
                sig TEXT COLLATE "C" NOT NULL,
                target_uuid TEXT COLLATE "C",
                video_id TEXT COLLATE "C",
                legacy_user_hash TEXT COLLATE "C",
                scope TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili'
            );

            CREATE TABLE IF NOT EXISTS events_set_aside (
                event_id TEXT COLLATE "C" PRIMARY KEY,
                v BIGINT NOT NULL,
                kind TEXT COLLATE "C" NOT NULL,
                origin TEXT COLLATE "C" NOT NULL,
                author TEXT COLLATE "C" NOT NULL,
                created_at BIGINT NOT NULL,
                received_at BIGINT NOT NULL DEFAULT 0,
                bucket4 TEXT COLLATE "C" NOT NULL DEFAULT '',
                payload_json TEXT COLLATE "C" NOT NULL,
                pow_nonce BIGINT NOT NULL,
                sig TEXT COLLATE "C" NOT NULL,
                target_uuid TEXT COLLATE "C",
                video_id TEXT COLLATE "C",
                legacy_user_hash TEXT COLLATE "C",
                scope TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili'
            );
            ALTER TABLE events ADD COLUMN IF NOT EXISTS scope TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili';
            ALTER TABLE events_set_aside ADD COLUMN IF NOT EXISTS scope TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili';
            CREATE INDEX IF NOT EXISTS idx_ev_author ON events(author);
            CREATE INDEX IF NOT EXISTS idx_ev_origin ON events(origin);
            CREATE INDEX IF NOT EXISTS idx_ev_target ON events(target_uuid);
            CREATE INDEX IF NOT EXISTS idx_ev_kind_author ON events(kind, author);
            CREATE INDEX IF NOT EXISTS idx_ev_video ON events(video_id);
            CREATE INDEX IF NOT EXISTS idx_ev_author_kind_recv ON events(author, kind, received_at);
            CREATE INDEX IF NOT EXISTS idx_ev_bucket_eid ON events(bucket4, event_id);
            CREATE INDEX IF NOT EXISTS idx_ev_scope_seq ON events(scope, ingest_seq);
            CREATE INDEX IF NOT EXISTS idx_ev_scope_bucket_eid ON events(scope, bucket4, event_id);
            CREATE INDEX IF NOT EXISTS idx_ev_target_author ON events(target_uuid, author);
            CREATE INDEX IF NOT EXISTS idx_ev_legacy_user
                ON events(legacy_user_hash) WHERE legacy_user_hash IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_ev_council
                ON events (
                    kind,
                    author,
                    (payload_json::jsonb ->> 'network'),
                    ((payload_json::jsonb ->> 'epoch')::bigint),
                    created_at
                )
                WHERE kind IN ('council.appoint', 'council.propose');

            CREATE TABLE IF NOT EXISTS segments_view (
                segment_id TEXT COLLATE "C" PRIMARY KEY,
                video_id TEXT COLLATE "C" NOT NULL,
                cid TEXT COLLATE "C" NOT NULL DEFAULT '',
                hash_full TEXT COLLATE "C" NOT NULL,
                hash_prefix4 TEXT COLLATE "C" NOT NULL,
                start_ms BIGINT NOT NULL,
                end_ms BIGINT NOT NULL,
                video_duration_ms BIGINT NOT NULL DEFAULT 0,
                category TEXT COLLATE "C" NOT NULL,
                action_type TEXT COLLATE "C" NOT NULL DEFAULT 'skip',
                description TEXT COLLATE "C" NOT NULL DEFAULT '',
                service TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili',
                author TEXT COLLATE "C" NOT NULL DEFAULT '',
                contributor_id TEXT COLLATE "C" NOT NULL DEFAULT '',
                origin TEXT COLLATE "C" NOT NULL DEFAULT 'genesis',
                votes BIGINT NOT NULL DEFAULT 0,
                vote_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                locked BIGINT NOT NULL DEFAULT 0,
                hidden BIGINT NOT NULL DEFAULT 0,
                views BIGINT NOT NULL DEFAULT 0,
                time_submitted_ms BIGINT NOT NULL DEFAULT 0,
                has_genesis_base BIGINT NOT NULL DEFAULT 0,
                base_cid TEXT COLLATE "C" NOT NULL DEFAULT '',
                base_category TEXT COLLATE "C" NOT NULL DEFAULT '',
                base_service TEXT COLLATE "C" NOT NULL DEFAULT '',
                base_votes BIGINT NOT NULL DEFAULT 0,
                base_locked BIGINT NOT NULL DEFAULT 0,
                base_hidden BIGINT NOT NULL DEFAULT 0,
                base_shadow_hidden BIGINT NOT NULL DEFAULT 0,
                base_views BIGINT NOT NULL DEFAULT 0
            );
            ALTER TABLE segments_view ADD COLUMN IF NOT EXISTS has_genesis_base BIGINT NOT NULL DEFAULT 0;
            ALTER TABLE segments_view ADD COLUMN IF NOT EXISTS base_cid TEXT COLLATE "C" NOT NULL DEFAULT '';
            ALTER TABLE segments_view ADD COLUMN IF NOT EXISTS base_category TEXT COLLATE "C" NOT NULL DEFAULT '';
            ALTER TABLE segments_view ADD COLUMN IF NOT EXISTS base_service TEXT COLLATE "C" NOT NULL DEFAULT '';
            ALTER TABLE segments_view ADD COLUMN IF NOT EXISTS base_votes BIGINT NOT NULL DEFAULT 0;
            ALTER TABLE segments_view ADD COLUMN IF NOT EXISTS base_locked BIGINT NOT NULL DEFAULT 0;
            ALTER TABLE segments_view ADD COLUMN IF NOT EXISTS base_hidden BIGINT NOT NULL DEFAULT 0;
            ALTER TABLE segments_view ADD COLUMN IF NOT EXISTS base_shadow_hidden BIGINT NOT NULL DEFAULT 0;
            ALTER TABLE segments_view ADD COLUMN IF NOT EXISTS base_views BIGINT NOT NULL DEFAULT 0;
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_indexes
                    WHERE schemaname = current_schema() AND indexname = 'idx_seg_prefix_cover'
                ) THEN
                    CREATE INDEX IF NOT EXISTS idx_seg_hash4
                        ON segments_view(hash_prefix4, service, action_type) WHERE hidden = 0 AND votes > -2;
                    CREATE INDEX IF NOT EXISTS idx_seg_full_labels
                        ON segments_view(action_type, service, hash_prefix4)
                        INCLUDE (
                            video_id, cid, hash_full, category, segment_id,
                            locked, votes, video_duration_ms, hidden
                        ) WHERE action_type = 'full' AND hidden = 0 AND votes > -2;
                END IF;
            END $$;
            CREATE INDEX IF NOT EXISTS idx_seg_vid_cid
                ON segments_view(video_id, cid) WHERE hidden = 0 AND votes > -2;
            CREATE INDEX IF NOT EXISTS idx_seg_non_genesis
                ON segments_view(segment_id) WHERE origin != 'genesis';
            DROP INDEX IF EXISTS idx_seg_contributor;
            CREATE INDEX IF NOT EXISTS idx_seg_category
                ON segments_view(category) WHERE hidden = 0 AND votes > -2;
            CREATE INDEX IF NOT EXISTS idx_seg_submitted
                ON segments_view(time_submitted_ms) WHERE hidden = 0 AND votes > -2;
            CREATE INDEX IF NOT EXISTS idx_seg_service_vis
                ON segments_view(service) WHERE hidden = 0 AND votes > -2;
            CREATE INDEX IF NOT EXISTS idx_seg_contributor_all ON segments_view(contributor_id);
            CREATE INDEX IF NOT EXISTS idx_seg_video_all ON segments_view(video_id, cid);

            CREATE TABLE IF NOT EXISTS user_names (
                scope TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili',
                public_user_id TEXT COLLATE "C" NOT NULL,
                user_name TEXT COLLATE "C" NOT NULL,
                PRIMARY KEY (scope, public_user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_unames_uid ON user_names(public_user_id);

            CREATE TABLE IF NOT EXISTS genesis_stats_scalars (
                scope TEXT COLLATE "C" PRIMARY KEY,
                all_segments BIGINT NOT NULL,
                not_hidden_segments BIGINT NOT NULL,
                all_base_views TEXT COLLATE "C" NOT NULL,
                visible_segments BIGINT NOT NULL,
                visible_base_skips BIGINT NOT NULL,
                visible_base_saved_ms BIGINT NOT NULL,
                all_videos_count BIGINT NOT NULL,
                visible_videos_count BIGINT NOT NULL,
                visible_contributors_count BIGINT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS genesis_stats_categories (
                scope TEXT COLLATE "C" NOT NULL,
                category TEXT COLLATE "C" NOT NULL,
                visible_segments BIGINT NOT NULL,
                PRIMARY KEY (scope, category)
            );

            CREATE TABLE IF NOT EXISTS genesis_stats_daily (
                scope TEXT COLLATE "C" NOT NULL,
                stat_date TEXT COLLATE "C" NOT NULL,
                visible_submissions BIGINT NOT NULL,
                PRIMARY KEY (scope, stat_date)
            );

            CREATE TABLE IF NOT EXISTS genesis_video_counts (
                scope TEXT COLLATE "C" NOT NULL,
                video_id TEXT COLLATE "C" NOT NULL,
                all_cnt BIGINT NOT NULL,
                visible_cnt BIGINT NOT NULL,
                PRIMARY KEY (scope, video_id)
            );

            CREATE TABLE IF NOT EXISTS genesis_stats_contributors (
                scope TEXT COLLATE "C" NOT NULL,
                contributor_id TEXT COLLATE "C" NOT NULL,
                visible_submissions BIGINT NOT NULL,
                base_skips BIGINT NOT NULL,
                base_saved_ms BIGINT NOT NULL,
                PRIMARY KEY (scope, contributor_id)
            );
            CREATE INDEX IF NOT EXISTS idx_gsc_subs
                ON genesis_stats_contributors(scope, visible_submissions DESC, base_saved_ms DESC, base_skips DESC, contributor_id ASC);
            CREATE INDEX IF NOT EXISTS idx_gsc_saved
                ON genesis_stats_contributors(scope, base_saved_ms DESC, base_skips DESC, visible_submissions DESC, contributor_id ASC);
            CREATE INDEX IF NOT EXISTS idx_gsc_skips
                ON genesis_stats_contributors(scope, base_skips DESC, base_saved_ms DESC, visible_submissions DESC, contributor_id ASC);

            CREATE TABLE IF NOT EXISTS local_skip_counters (
                service TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili',
                stat_date TEXT COLLATE "C" NOT NULL,
                segment_id TEXT COLLATE "C" NOT NULL,
                skip_count BIGINT NOT NULL DEFAULT 0,
                updated_at BIGINT NOT NULL DEFAULT 0,
                PRIMARY KEY (service, stat_date, segment_id)
            );

            CREATE TABLE IF NOT EXISTS stats_rollups (
                service TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili',
                stat_date TEXT COLLATE "C" NOT NULL,
                node_pubkey TEXT COLLATE "C" NOT NULL,
                rev BIGINT NOT NULL,
                updated_at BIGINT NOT NULL,
                rollup_hash TEXT COLLATE "C" NOT NULL,
                raw_json TEXT COLLATE "C" NOT NULL,
                recv_seq BIGINT NOT NULL DEFAULT 0,
                PRIMARY KEY (service, stat_date, node_pubkey)
            );
            CREATE INDEX IF NOT EXISTS idx_rollups_date ON stats_rollups(stat_date);
            CREATE INDEX IF NOT EXISTS idx_rollups_recv_seq ON stats_rollups(recv_seq);

            CREATE TABLE IF NOT EXISTS daily_skip_counters (
                service TEXT COLLATE "C" NOT NULL DEFAULT 'Bilibili',
                stat_date TEXT COLLATE "C" NOT NULL,
                node_pubkey TEXT COLLATE "C" NOT NULL,
                segment_id TEXT COLLATE "C" NOT NULL,
                skip_count BIGINT NOT NULL,
                updated_at BIGINT NOT NULL,
                PRIMARY KEY (service, stat_date, node_pubkey, segment_id)
            );
            CREATE INDEX IF NOT EXISTS idx_daily_skips_date ON daily_skip_counters(stat_date);
            CREATE INDEX IF NOT EXISTS idx_daily_skips_seg ON daily_skip_counters(segment_id);

            CREATE TABLE IF NOT EXISTS local_node_witnesses (
                stat_date TEXT COLLATE "C" NOT NULL,
                node_pubkey TEXT COLLATE "C" NOT NULL,
                bridge_pubkey TEXT COLLATE "C" NOT NULL,
                suite BIGINT NOT NULL,
                version TEXT COLLATE "C" NOT NULL,
                reachability TEXT COLLATE "C" NOT NULL,
                public_url TEXT COLLATE "C" NOT NULL DEFAULT '',
                last_seen_ms BIGINT NOT NULL,
                dirty BIGINT NOT NULL DEFAULT 1,
                bridge_pubkey_b64 TEXT COLLATE "C" NOT NULL DEFAULT '',
                bridge_bind_sig TEXT COLLATE "C" NOT NULL DEFAULT '',
                PRIMARY KEY (stat_date, node_pubkey)
            );

            CREATE TABLE IF NOT EXISTS node_census_rollups (
                stat_date TEXT COLLATE "C" NOT NULL,
                anchor_pubkey TEXT COLLATE "C" NOT NULL,
                rev BIGINT NOT NULL,
                updated_at BIGINT NOT NULL,
                rollup_hash TEXT COLLATE "C" NOT NULL,
                raw_json TEXT COLLATE "C" NOT NULL,
                recv_seq BIGINT NOT NULL DEFAULT 0,
                PRIMARY KEY (stat_date, anchor_pubkey)
            );
            CREATE INDEX IF NOT EXISTS idx_node_census_rollups_date ON node_census_rollups(stat_date);
            CREATE INDEX IF NOT EXISTS idx_node_census_rollups_seq ON node_census_rollups(recv_seq);

            CREATE TABLE IF NOT EXISTS daily_node_census (
                stat_date TEXT COLLATE "C" NOT NULL,
                anchor_pubkey TEXT COLLATE "C" NOT NULL,
                node_pubkey TEXT COLLATE "C" NOT NULL,
                bridge_pubkey TEXT COLLATE "C" NOT NULL,
                suite BIGINT NOT NULL,
                version TEXT COLLATE "C" NOT NULL,
                reachability TEXT COLLATE "C" NOT NULL,
                public_url TEXT COLLATE "C" NOT NULL DEFAULT '',
                last_seen_ms BIGINT NOT NULL,
                bridge_pubkey_b64 TEXT COLLATE "C" NOT NULL DEFAULT '',
                bridge_bind_sig TEXT COLLATE "C" NOT NULL DEFAULT '',
                PRIMARY KEY (stat_date, anchor_pubkey, node_pubkey)
            );
            CREATE INDEX IF NOT EXISTS idx_daily_node_census_date ON daily_node_census(stat_date);
            CREATE INDEX IF NOT EXISTS idx_daily_node_census_node ON daily_node_census(node_pubkey);

            CREATE TABLE IF NOT EXISTS display_profiles (
                subject_kind TEXT COLLATE "C" NOT NULL,
                subject_id TEXT COLLATE "C" NOT NULL,
                display_name TEXT COLLATE "C" NOT NULL,
                rev BIGINT NOT NULL,
                updated_at BIGINT NOT NULL,
                signer_pubkey TEXT COLLATE "C" NOT NULL,
                profile_hash TEXT COLLATE "C" NOT NULL,
                raw_json TEXT COLLATE "C" NOT NULL,
                recv_seq BIGINT NOT NULL DEFAULT 0,
                PRIMARY KEY (subject_kind, subject_id, signer_pubkey)
            );
            CREATE INDEX IF NOT EXISTS idx_display_profiles_seq ON display_profiles(recv_seq);
            CREATE INDEX IF NOT EXISTS idx_display_profiles_subject ON display_profiles(subject_kind, subject_id);
            CREATE INDEX IF NOT EXISTS idx_display_profiles_signer ON display_profiles(signer_pubkey);

            CREATE TABLE IF NOT EXISTS statements (
                kind TEXT COLLATE "C" NOT NULL,
                signer TEXT COLLATE "C" NOT NULL,
                rev BIGINT NOT NULL,
                updated_at BIGINT NOT NULL,
                expires_at BIGINT NOT NULL DEFAULT 0,
                live BIGINT NOT NULL DEFAULT 1,
                hash TEXT COLLATE "C" NOT NULL,
                raw_json TEXT COLLATE "C" NOT NULL,
                recv_seq BIGINT NOT NULL,
                PRIMARY KEY (kind, signer)
            );
            CREATE INDEX IF NOT EXISTS idx_statements_seq ON statements(recv_seq);

            CREATE TABLE IF NOT EXISTS peer_cursors (
                peer_url TEXT COLLATE "C" PRIMARY KEY,
                peer_pubkey TEXT COLLATE "C" NOT NULL DEFAULT '',
                last_seq BIGINT NOT NULL DEFAULT 0,
                last_sync_ms BIGINT NOT NULL DEFAULT 0,
                fail_count BIGINT NOT NULL DEFAULT 0,
                bad_score BIGINT NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS event_sources (
                event_id TEXT COLLATE "C" PRIMARY KEY,
                peer_url TEXT COLLATE "C" NOT NULL,
                received_at BIGINT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_event_sources_peer ON event_sources(peer_url);
            "#,
        )?;
        let has_legacy_gen_table: bool = conn
            .query_opt(
                "SELECT 1 FROM information_schema.tables
                 WHERE table_schema = current_schema() AND table_name = 'genesis_segments'",
                sql_params![],
                |_| Ok(true),
            )?
            .unwrap_or(false);
        if has_legacy_gen_table {
            conn.with_tx(|tx| {
                tx.execute_batch(
                    r#"
                    INSERT INTO segments_view (
                        segment_id, video_id, cid, hash_full, hash_prefix4,
                        start_ms, end_ms, video_duration_ms, category, action_type,
                        description, service, author, contributor_id, origin,
                        votes, vote_score, locked, hidden, views, time_submitted_ms,
                        has_genesis_base, base_cid, base_category, base_service,
                        base_votes, base_locked, base_hidden, base_shadow_hidden, base_views
                    )
                    SELECT
                        g.segment_id, g.video_id, g.cid, g.hash_full, g.hash_prefix4,
                        g.start_ms, g.end_ms, g.video_duration_ms, g.category, g.action_type,
                        g.description, g.service, '', g.legacy_user_id, 'genesis',
                        g.base_votes, CAST(g.base_votes AS DOUBLE PRECISION),
                        CASE WHEN g.base_locked != 0 THEN 1 ELSE 0 END,
                        CASE WHEN g.base_hidden != 0 OR g.base_shadow_hidden != 0 THEN 1 ELSE 0 END,
                        g.base_views, g.time_submitted_ms,
                        1, g.cid, g.category, g.service,
                        g.base_votes, g.base_locked, g.base_hidden, g.base_shadow_hidden, g.base_views
                    FROM genesis_segments g
                    WHERE true
                    ON CONFLICT(segment_id) DO UPDATE SET
                        author = '',
                        contributor_id = excluded.contributor_id,
                        origin = 'genesis',
                        has_genesis_base = 1,
                        base_cid = excluded.base_cid,
                        base_category = excluded.base_category,
                        base_service = excluded.base_service,
                        base_votes = excluded.base_votes,
                        base_locked = excluded.base_locked,
                        base_hidden = excluded.base_hidden,
                        base_shadow_hidden = excluded.base_shadow_hidden,
                        base_views = excluded.base_views;
                    DROP TABLE genesis_segments CASCADE;
                    "#,
                )?;
                Ok(())
            })?;
        }
        let old_author_idx: Option<String> = conn.query_opt(
            "SELECT indexdef FROM pg_indexes
             WHERE schemaname = current_schema() AND indexname = 'idx_seg_author_all'",
            sql_params![],
            |r| r.get::<String>(0),
        )?;
        if matches!(old_author_idx, Some(ref def) if !def.contains(" WHERE ")) {
            conn.execute_batch("DROP INDEX IF EXISTS idx_seg_author_all;")?;
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_seg_author_all
                ON segments_view(author) WHERE origin != 'genesis';
             CREATE INDEX IF NOT EXISTS idx_seg_contrib_fed_time
                ON segments_view(contributor_id, time_submitted_ms DESC, segment_id ASC)
                WHERE origin != 'genesis';
             CREATE INDEX IF NOT EXISTS idx_seg_author_fed_time
                ON segments_view(author, time_submitted_ms DESC, segment_id ASC)
                WHERE origin != 'genesis';",
        )?;
        // Upgrade pre-scope genesis tables to include leading `scope` PK column (idempotent).
        let primary_scope = crate::db::genesis::read_genesis_primary_service(conn);
        for (table, pk_cols) in [
            (
                "genesis_lock_categories",
                "scope, video_id, category, action_type, service",
            ),
            ("genesis_vip_users", "scope, legacy_user_id"),
            ("user_names", "scope, public_user_id"),
        ] {
            let has_scope: bool = conn
                .query_opt(
                    "SELECT 1 FROM information_schema.columns
                     WHERE table_schema = current_schema() AND table_name = ?1 AND column_name = 'scope'",
                    sql_params![table],
                    |_| Ok(true),
                )?
                .unwrap_or(false);
            if !has_scope {
                conn.with_tx(|tx| {
                    tx.execute_batch(&format!(
                        "ALTER TABLE {table} ADD COLUMN scope TEXT COLLATE \"C\" NOT NULL DEFAULT 'Bilibili';"
                    ))?;
                    if primary_scope != crate::sites::DEFAULT_SITE {
                        tx.execute(
                            &format!("UPDATE {table} SET scope = ?1"),
                            sql_params![&primary_scope],
                        )?;
                    }
                    tx.execute_batch(&format!(
                        "ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {table}_pkey;
                         ALTER TABLE {table} ADD PRIMARY KEY ({pk_cols});"
                    ))
                })?;
            }
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_glc_video ON genesis_lock_categories(video_id);
             CREATE INDEX IF NOT EXISTS idx_gvip_uid ON genesis_vip_users(legacy_user_id);
             CREATE INDEX IF NOT EXISTS idx_unames_uid ON user_names(public_user_id);",
        )?;
        // Upgrade pre-v8 stats tables to include leading `service` PK column (idempotent).
        for (table, pk_cols) in [
            ("local_skip_counters", "service, stat_date, segment_id"),
            ("stats_rollups", "service, stat_date, node_pubkey"),
            ("daily_skip_counters", "service, stat_date, node_pubkey, segment_id"),
        ] {
            let has_svc: bool = conn
                .query_opt(
                    "SELECT 1 FROM information_schema.columns
                     WHERE table_schema = current_schema() AND table_name = ?1 AND column_name = 'service'",
                    sql_params![table],
                    |_| Ok(true),
                )?
                .unwrap_or(false);
            if !has_svc {
                conn.with_tx(|tx| {
                    tx.execute_batch(&format!(
                        "ALTER TABLE {table} ADD COLUMN service TEXT COLLATE \"C\" NOT NULL DEFAULT 'Bilibili';
                         ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {table}_pkey;
                         ALTER TABLE {table} ADD PRIMARY KEY ({pk_cols});"
                    ))
                })?;
            }
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_rollups_service_date ON stats_rollups(service, stat_date);
             CREATE INDEX IF NOT EXISTS idx_daily_skips_service_date ON daily_skip_counters(service, stat_date);",
        )?;
        // Upgrade legacy 2-column PK `display_profiles(subject_kind, subject_id)` to the
        // commutative 3-column PK `(subject_kind, subject_id, signer_pubkey)` (idempotent).
        {
            let pk_cols_cnt: i64 = conn.query_row(
                "SELECT COUNT(*)
                 FROM information_schema.table_constraints tc
                 JOIN information_schema.key_column_usage kcu
                   ON tc.constraint_name = kcu.constraint_name
                  AND tc.table_schema = kcu.table_schema
                 WHERE tc.table_schema = current_schema()
                   AND tc.table_name = 'display_profiles'
                   AND tc.constraint_type = 'PRIMARY KEY'",
                sql_params![],
                |r| r.get(0),
            )?;
            if pk_cols_cnt < 3 {
                let pkey_name: Option<String> = conn.query_opt(
                    "SELECT constraint_name
                     FROM information_schema.table_constraints
                     WHERE table_schema = current_schema()
                       AND table_name = 'display_profiles'
                       AND constraint_type = 'PRIMARY KEY'
                     LIMIT 1",
                    sql_params![],
                    |r| r.get(0),
                )?;
                conn.with_tx(|tx| {
                    if let Some(ref cname) = pkey_name {
                        let escaped = cname.replace('"', "\"\"");
                        tx.execute_batch(&format!(
                            "ALTER TABLE display_profiles DROP CONSTRAINT IF EXISTS \"{escaped}\";"
                        ))?;
                    }
                    tx.execute_batch(
                        "ALTER TABLE display_profiles ADD PRIMARY KEY (subject_kind, subject_id, signer_pubkey);",
                    )
                })?;
            }
            conn.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_display_profiles_subject ON display_profiles(subject_kind, subject_id);
                 CREATE INDEX IF NOT EXISTS idx_display_profiles_signer ON display_profiles(signer_pubkey);
                 ALTER TABLE local_node_witnesses ADD COLUMN IF NOT EXISTS bridge_pubkey_b64 TEXT COLLATE \"C\" NOT NULL DEFAULT '';
                 ALTER TABLE local_node_witnesses ADD COLUMN IF NOT EXISTS bridge_bind_sig TEXT COLLATE \"C\" NOT NULL DEFAULT '';
                 ALTER TABLE daily_node_census ADD COLUMN IF NOT EXISTS bridge_pubkey_b64 TEXT COLLATE \"C\" NOT NULL DEFAULT '';
                 ALTER TABLE daily_node_census ADD COLUMN IF NOT EXISTS bridge_bind_sig TEXT COLLATE \"C\" NOT NULL DEFAULT '';",
            )?;
        }
        conn.execute(
            &format!(
                "UPDATE stats_rollups SET updated_at = 0
                 WHERE updated_at != 0
                   AND (((raw_json::jsonb ->> 'v')::bigint) != {} OR (raw_json::jsonb ->> 'service') IS NULL)",
                crate::protocol::ROLLUP_FORMAT_VERSION
            ),
            sql_params![],
        )?;
        crate::db::backfill_event_scopes_if_needed(conn)?;
        crate::db::normalize_legacy_genesis_service_if_needed(conn)?;
        // Backfill derived hash-prefix lookup index if lock categories exist without hashes.
        let missing_vids: Vec<String> = conn.query_collect(
            "SELECT DISTINCT video_id FROM genesis_lock_categories
             WHERE video_id NOT IN (SELECT video_id FROM lock_category_hashes)",
            sql_params![],
            |r| r.get::<String>(0),
        )?;
        if !missing_vids.is_empty() {
            conn.with_tx(|tx| {
                for vid in &missing_vids {
                    let h = crate::crypto::video_id_sha256_hex(vid);
                    tx.execute(
                        "INSERT INTO lock_category_hashes (video_id, hash_full, hash_prefix4)
                         VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
                        sql_params![vid, &h, &h[..4]],
                    )?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// Open a standalone read-only (or read-write on Postgres) `Box<dyn DbConn + Send>` from [`crate::config::Config`]
/// for CLI commands (`verify-genesis`, `network`, `appoint`, `council *`).
/// Returns `Ok(None)` when the backend is SQLite and the database file does not exist yet.
pub fn open_cli_conn(cfg: &crate::config::Config) -> Result<Option<Box<dyn DbConn + Send>>> {
    match cfg.storage_backend_kind()? {
        StorageBackendKind::Sqlite => {
            if !cfg.node.db_path.exists() {
                return Ok(None);
            }
            let conn = rusqlite::Connection::open_with_flags(
                &cfg.node.db_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .with_context(|| format!("cannot open {}", cfg.node.db_path.display()))?;
            let cache_kb = crate::db::genesis::import_cache_kb();
            let threads = crate::db::genesis::sqlite_bulk_worker_threads();
            let _ = conn.execute_batch(&format!(
                "PRAGMA cache_size = {cache_kb};
                 PRAGMA threads = {threads};
                 PRAGMA temp_store = FILE;"
            ));
            Ok(Some(Box::new(conn)))
        }
        #[cfg(feature = "postgres")]
        StorageBackendKind::Postgres => {
            let conn = pg::PgConn::connect(&cfg.storage.url)?;
            pg::init_postgres_schema(&conn)?;
            Ok(Some(Box::new(conn)))
        }
        #[cfg(not(feature = "postgres"))]
        StorageBackendKind::Postgres => unreachable!(),
    }
}
