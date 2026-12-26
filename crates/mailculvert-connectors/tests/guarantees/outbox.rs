//! The outbox on SQLite, and with the `containers` feature on PostgreSQL 18 and MySQL 8.4.

use std::{path::PathBuf, sync::Mutex, time::Duration};

use mailculvert_app::{
    ports::{BoxFuture, TestStatus, TestStep},
    sources::{SourceKinds, SourceState, StoredSource},
};
use serde_json::json;
use sqlx::{
    AssertSqlSafe, Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode},
};

use crate::{
    kit::{Harness, message, messages},
    scenarios,
    world::{Connection, Installation, Mood, World, assert_clean_logs, assert_no_canary, until},
};

#[derive(Default)]
struct Sqlite {
    /// The database of the application, in the source directory of the current installation.
    file: Mutex<Option<(PathBuf, SqlitePool)>>,
    /// With a write-ahead log, as most applications have it, instead of SQLite's default.
    has_log: bool,
}

impl Sqlite {
    fn pool(&self) -> SqlitePool {
        self.file.lock().unwrap().as_ref().unwrap().1.clone()
    }
}

/// The columns of the tests besides those of the documentation: a name, by which a message is found again.
macro_rules! insert {
    ($pool:expr, $sql:literal, $messages:expr) => {{
        let mut transaction = $pool.begin().await.unwrap();
        for (name, payload) in $messages {
            let query = sqlx::query($sql).bind(name.clone()).bind(payload.clone());
            query.execute(&mut *transaction).await.unwrap();
        }
        transaction.commit().await.unwrap();
    }};
}

const LEFT: &str = "SELECT COUNT(*) FROM mail_outbox WHERE status NOT IN ('sent', 'failed')";
const REFUSED: &str = "SELECT reason FROM mail_outbox WHERE status = 'failed'";

fn codes(reasons: Vec<String>) -> Vec<String> {
    let codes = reasons
        .iter()
        .map(|reason| reason.split(':').next().unwrap().to_owned());
    codes.collect()
}

impl Harness for Sqlite {
    fn connection(&self) -> Connection {
        Connection {
            kind: "sqlite_outbox",
            settings: json!({
                "file": "shop.db", "table": "mail_outbox", "claim_seconds": 10,
                "allow_internal_destination": true,
            }),
            password: None,
        }
    }

    fn clear<'a>(&'a self, installation: &'a Installation) -> BoxFuture<'a, ()> {
        Box::pin(async {
            let path = installation.path.join("sources/shop.db");
            let options = SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .journal_mode(if self.has_log {
                    SqliteJournalMode::Wal
                } else {
                    SqliteJournalMode::Delete
                })
                .busy_timeout(Duration::from_secs(20));
            let pool = SqlitePool::connect_with(options).await.unwrap();
            for sql in [
                include_str!("../../../../docs/outbox/sqlite.sql"),
                "ALTER TABLE mail_outbox ADD name TEXT",
            ] {
                sqlx::raw_sql(sql).execute(&pool).await.unwrap();
            }
            *self.file.lock().unwrap() = Some((path, pool));
        })
    }

    fn publish<'a>(&'a self, messages: &'a [(String, String)]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let pool = self.pool();
            insert!(
                pool,
                "INSERT INTO mail_outbox (name, payload) VALUES (?, ?)",
                messages
            );
        })
    }

    fn deliver_again<'a>(&'a self, (name, _): &'a (String, String)) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            sqlx::query(
                "UPDATE mail_outbox SET status = 'pending', available_at = 0 WHERE name = ?",
            )
            .bind(name)
            .execute(&self.pool())
            .await
            .unwrap();
        })
    }

    fn left(&self) -> BoxFuture<'_, u64> {
        Box::pin(async {
            let left: i64 = sqlx::query_scalar(LEFT)
                .fetch_one(&self.pool())
                .await
                .unwrap();
            left as u64
        })
    }

    fn refused(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async {
            codes(
                sqlx::query_scalar(REFUSED)
                    .fetch_all(&self.pool())
                    .await
                    .unwrap(),
            )
        })
    }

    /// There is no connection. The application keeps the file to itself for a moment instead.
    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {
            let mut transaction = self.pool().begin_with("BEGIN EXCLUSIVE").await.unwrap();
            sqlx::query("UPDATE mail_outbox SET attempts = attempts")
                .execute(&mut *transaction)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            transaction.commit().await.unwrap();
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite() {
    scenarios::run(&Sqlite::default()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_ten_thousand_with_crashes() {
    let source = Sqlite {
        has_log: true,
        ..Sqlite::default()
    };
    scenarios::ten_thousand(&source).await;
}

async fn sqlite_source() -> (Sqlite, Installation) {
    let source = Sqlite::default();
    let installation = Installation::create().await;
    source.clear(&installation).await;
    (source, installation)
}

/// Runs the connection test of the first instance.
async fn test(world: &World, connection: &Connection) -> Vec<TestStep> {
    let stored = StoredSource {
        record: connection.record(),
        secrets: connection.secrets(),
    };
    let steps = world.instances[0].test(stored).await.unwrap();
    assert_no_canary(&format!("{steps:?}"));
    steps
}

fn problem(steps: &[TestStep]) -> Option<String> {
    let mut failed = steps
        .iter()
        .filter(|step| step.status == TestStatus::Failed);
    failed.next().map(|step| step.detail.clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_stay_at_the_source_while_the_disk_reserve_is_reached() {
    let (source, installation) = sqlite_source().await;
    source.publish(&messages("m", 3)).await;
    let connection = source.connection();
    let world = installation.start_with(&connection, Mood::Normal, connection.record(), u32::MAX);
    let world = world.await;
    until("the source waits", async || {
        world.state() == Some(SourceState::Waiting)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!((installation.messages().await, source.left().await), (0, 3));
    world.stop().await;
    assert_eq!(source.left().await, 3);
}

/// Longer than a claim, which must therefore be renewed: the row is never taken twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_outlives_a_slow_gateway() {
    let (source, installation) = sqlite_source().await;
    source.publish(&[message("a")]).await;
    let slow = Mood::Slow(Duration::from_secs(14));
    let mut world = installation.start(&source.connection(), slow).await;
    world.add_instance();
    until("it is stored", async || installation.messages().await == 1).await;
    until("it is settled", async || source.left().await == 0).await;
    let attempts: i64 = sqlx::query_scalar("SELECT attempts FROM mail_outbox")
        .fetch_one(&source.pool())
        .await
        .unwrap();
    assert_eq!(attempts, 1);
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_limit_holds() {
    let (source, installation) = sqlite_source().await;
    source.publish(&messages("m", 60)).await;
    let connection = source.connection();
    let mut record = connection.record();
    record.rate_per_second = std::num::NonZeroU32::new(20);
    let started = tokio::time::Instant::now();
    let world = installation
        .start_with(&connection, Mood::Normal, record, 0)
        .await;
    until("all are stored", async || {
        installation.messages().await == 60
    })
    .await;
    // 60 at 20 per second, less the first one and the burst.
    assert!(
        started.elapsed() >= Duration::from_millis(2850),
        "{:?}",
        started.elapsed()
    );
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_source_does_not_disturb_another() {
    let (source, installation) = sqlite_source().await;
    let connection = source.connection();
    let world = installation.start(&connection, Mood::Normal).await;
    let mut broken = connection
        .clone()
        .with("file", json!("canary-missing.db"))
        .record();
    broken.id = mailculvert_domain::id::SourceId::new(mailculvert_testkit::fixture::START, [8; 10]);
    world
        .inputs
        .set
        .lock()
        .unwrap()
        .sources
        .push(broken.clone());
    world.instances[0].refresh();
    let state = async |id| {
        let health = world.instances[0]
            .health()
            .into_iter()
            .find(|health| health.source == id);
        health.map(|health| (health.state, health.problem))
    };
    until("the other fails", async || {
        state(broken.id)
            .await
            .is_some_and(|(state, _)| state == SourceState::Failing)
    })
    .await;
    source.publish(&messages("m", 20)).await;
    until("all are stored", async || {
        installation.messages().await == 20
    })
    .await;
    let (_, problem) = state(broken.id).await.unwrap();
    assert_no_canary(&problem.unwrap());
    // Disabling it ends its task and leaves the first one alone.
    world.inputs.set.lock().unwrap().sources[1].enabled = false;
    world.instances[0].refresh();
    until("it is gone", async || {
        world.instances[0].health().len() == 1
    })
    .await;
    assert_eq!(world.health().accepted, 20);
    world.stop().await;
    assert_clean_logs();
}

/// Each of these would lose messages without a trace, or fail for every row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_table_that_does_not_fit_is_found_by_the_test() {
    let (source, installation) = sqlite_source().await;
    source.publish(&[message("a")]).await;
    let missing = source.connection().with("table", json!("nowhere"));
    let world = installation.start(&missing, Mood::Normal).await;
    let pool = source.pool();
    let columns = "payload TEXT, status TEXT, attempts INTEGER, available_at INTEGER, reason TEXT";
    for (table, key) in [
        ("reused", "id INTEGER PRIMARY KEY"),
        ("ambiguous", "id TEXT"),
        ("pair", "id TEXT, part TEXT, UNIQUE (id, part)"),
        ("binary_key", "id BLOB PRIMARY KEY"),
    ] {
        let (key, constraint) = key
            .split_once(", UNIQUE")
            .map_or((key, String::new()), |(key, rest)| {
                (key, format!(", UNIQUE{rest}"))
            });
        let sql = format!("CREATE TABLE {table} ({key}, {columns}{constraint})");
        sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(&pool)
            .await
            .unwrap();
        let steps = test(&world, &source.connection().with("table", json!(table))).await;
        assert!(
            problem(&steps).unwrap().starts_with("key_column"),
            "{table}: {steps:?}"
        );
    }
    let good = source.connection();
    assert_eq!(problem(&test(&world, &good).await), None);
    for (field, value, expected) in [
        ("table", json!("nowhere"), "key_column"),
        ("payload_column", json!("nowhere"), "a column is missing"),
        (
            "reason_column",
            json!("x; DROP TABLE mail_outbox"),
            "reason_column",
        ),
        ("file", json!("../gateway.db"), "file"),
        ("file", json!("canary.db"), "the database file"),
    ] {
        let steps = test(&world, &good.clone().with(field, value)).await;
        assert!(
            problem(&steps).unwrap().starts_with(expected),
            "{field}: {steps:?}"
        );
    }
    // Testing takes nothing.
    let row = sqlx::query("SELECT status, attempts FROM mail_outbox")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (row.get::<String, _>(0), row.get::<i64, _>(1)),
        ("pending".to_owned(), 0)
    );
    world.stop().await;
}

#[cfg(feature = "containers")]
mod containers {
    use sqlx::{MySqlPool, PgPool};
    use testcontainers::{
        ContainerAsync, GenericImage, ImageExt,
        core::{IntoContainerPort, WaitFor},
        runners::AsyncRunner,
    };

    use super::*;
    use crate::{rabbitmq::certificate, world::CANARY};

    const PASSWORD: &str = "canary-outbox-password";
    const USER: &str = "mailculvert_source";

    fn setup(sql: &str) -> String {
        assert!(sql.contains("change-me"));
        sql.replace("change-me", PASSWORD)
    }

    fn connection(kind: &'static str, port: u16, database: &str, authorities: &str) -> Connection {
        Connection {
            kind,
            settings: json!({
                "host": "127.0.0.1", "port": port, "tls": "verify", "username": USER,
                "certificate_authorities": authorities, "database": database, "table": "mail_outbox",
                "claim_seconds": 10, "allow_internal_destination": true,
            }),
            password: Some(PASSWORD.to_owned()),
        }
    }

    struct Postgres {
        pool: PgPool,
        connection: Connection,
        _container: ContainerAsync<GenericImage>,
    }

    impl Postgres {
        async fn start() -> Self {
            let (certificate, key) = certificate();
            let ready =
                WaitFor::message_on_stderr("listening on IPv4 address \"0.0.0.0\", port 5432");
            let start = "install -o postgres -m 600 /key.pem /tls.key && install -o postgres /cert.pem /tls.crt
                         exec docker-entrypoint.sh postgres -c ssl=on -c ssl_key_file=/tls.key \
                         -c ssl_cert_file=/tls.crt";
            let container = GenericImage::new("postgres", "18")
                .with_entrypoint("sh")
                .with_exposed_port(5432.tcp())
                .with_wait_for(ready)
                .with_copy_to("/cert.pem", certificate.clone().into_bytes())
                .with_copy_to("/key.pem", key.into_bytes())
                .with_env_var("POSTGRES_PASSWORD", "postgres")
                .with_cmd(["-c", start])
                .start()
                .await
                .unwrap();
            let port = container.get_host_port_ipv4(5432).await.unwrap();
            let url = format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres");
            let mut pool = PgPool::connect(&url).await;
            for _ in 0..50 {
                if pool.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                pool = PgPool::connect(&url).await;
            }
            let pool = pool.unwrap();
            let sql = setup(include_str!("../../../../docs/outbox/postgres.sql"));
            sqlx::raw_sql(AssertSqlSafe(sql))
                .execute(&pool)
                .await
                .unwrap();
            let name = "ALTER TABLE mail_outbox ADD name TEXT";
            sqlx::raw_sql(name).execute(&pool).await.unwrap();
            Self {
                pool,
                connection: connection("postgres_outbox", port, "postgres", &certificate),
                _container: container,
            }
        }
    }

    impl Harness for Postgres {
        fn connection(&self) -> Connection {
            self.connection.clone()
        }

        fn clear<'a>(&'a self, _: &'a Installation) -> BoxFuture<'a, ()> {
            Box::pin(async {
                sqlx::raw_sql("DELETE FROM mail_outbox")
                    .execute(&self.pool)
                    .await
                    .unwrap();
            })
        }

        fn publish<'a>(&'a self, messages: &'a [(String, String)]) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                insert!(
                    self.pool,
                    "INSERT INTO mail_outbox (name, payload) VALUES ($1, $2)",
                    messages
                );
            })
        }

        fn deliver_again<'a>(&'a self, (name, _): &'a (String, String)) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                sqlx::query(
                    "UPDATE mail_outbox SET status = 'pending', available_at = 0 WHERE name = $1",
                )
                .bind(name)
                .execute(&self.pool)
                .await
                .unwrap();
            })
        }

        fn left(&self) -> BoxFuture<'_, u64> {
            Box::pin(async {
                let left: i64 = sqlx::query_scalar(LEFT)
                    .fetch_one(&self.pool)
                    .await
                    .unwrap();
                left as u64
            })
        }

        fn refused(&self) -> BoxFuture<'_, Vec<String>> {
            Box::pin(async {
                codes(
                    sqlx::query_scalar(REFUSED)
                        .fetch_all(&self.pool)
                        .await
                        .unwrap(),
                )
            })
        }

        fn disconnect(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {
                sqlx::query(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1",
                )
                .bind(USER)
                .fetch_all(&self.pool)
                .await
                .unwrap();
            })
        }
    }

    struct MySql {
        pool: MySqlPool,
        connection: Connection,
        _container: ContainerAsync<GenericImage>,
    }

    impl MySql {
        async fn start() -> Self {
            let (certificate, key) = certificate();
            let ready = WaitFor::message_on_stderr("port: 3306  MySQL Community Server");
            let container = GenericImage::new("mysql", "8.4")
                .with_exposed_port(3306.tcp())
                .with_wait_for(ready)
                .with_copy_to("/cert.pem", certificate.clone().into_bytes())
                .with_copy_to("/key.pem", key.into_bytes())
                .with_env_var("MYSQL_ALLOW_EMPTY_PASSWORD", "yes")
                .with_env_var("MYSQL_DATABASE", "shop")
                .with_cmd([
                    "--ssl-cert=/cert.pem",
                    "--ssl-key=/key.pem",
                    "--ssl-ca=/cert.pem",
                ])
                .with_startup_timeout(Duration::from_secs(180))
                .start()
                .await
                .unwrap();
            let port = container.get_host_port_ipv4(3306).await.unwrap();
            let pool = MySqlPool::connect(&format!("mysql://root@127.0.0.1:{port}/shop"))
                .await
                .unwrap();
            let sql = setup(include_str!("../../../../docs/outbox/mysql.sql"));
            sqlx::raw_sql(AssertSqlSafe(sql))
                .execute(&pool)
                .await
                .unwrap();
            let name = "ALTER TABLE mail_outbox ADD name VARCHAR(64), ADD KEY (name)";
            sqlx::raw_sql(name).execute(&pool).await.unwrap();
            Self {
                pool,
                connection: connection("mysql_outbox", port, "shop", &certificate),
                _container: container,
            }
        }
    }

    impl Harness for MySql {
        fn connection(&self) -> Connection {
            self.connection.clone()
        }

        fn clear<'a>(&'a self, _: &'a Installation) -> BoxFuture<'a, ()> {
            Box::pin(async {
                sqlx::raw_sql("DELETE FROM mail_outbox")
                    .execute(&self.pool)
                    .await
                    .unwrap();
            })
        }

        fn publish<'a>(&'a self, messages: &'a [(String, String)]) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                insert!(
                    self.pool,
                    "INSERT INTO mail_outbox (name, payload) VALUES (?, ?)",
                    messages
                );
            })
        }

        fn deliver_again<'a>(&'a self, (name, _): &'a (String, String)) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                sqlx::query(
                    "UPDATE mail_outbox SET status = 'pending', available_at = 0 WHERE name = ?",
                )
                .bind(name)
                .execute(&self.pool)
                .await
                .unwrap();
            })
        }

        fn left(&self) -> BoxFuture<'_, u64> {
            Box::pin(async {
                let left: i64 = sqlx::query_scalar(LEFT)
                    .fetch_one(&self.pool)
                    .await
                    .unwrap();
                left as u64
            })
        }

        fn refused(&self) -> BoxFuture<'_, Vec<String>> {
            Box::pin(async {
                codes(
                    sqlx::query_scalar(REFUSED)
                        .fetch_all(&self.pool)
                        .await
                        .unwrap(),
                )
            })
        }

        fn disconnect(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {
                let sql =
                    "SELECT CAST(ID AS SIGNED) FROM information_schema.PROCESSLIST WHERE USER = ?";
                let ids = sqlx::query_scalar::<_, i64>(sql)
                    .bind(USER)
                    .fetch_all(&self.pool)
                    .await
                    .unwrap();
                for id in ids {
                    // It may have ended by itself.
                    let _ = sqlx::raw_sql(AssertSqlSafe(format!("KILL {id}")))
                        .execute(&self.pool)
                        .await;
                }
            })
        }
    }

    /// What only a server can show: least privilege, the certificate, and the sign-in.
    async fn refuses_a_weak_connection(source: &dyn Harness) {
        let installation = Installation::create().await;
        source.clear(&installation).await;
        source.publish(&[message("a")]).await;
        let good = source.connection();
        let mut wrong_password = good.clone();
        wrong_password.password = Some(format!("{CANARY}-wrong"));
        let world = installation.start(&wrong_password, Mood::Normal).await;
        until("the source fails", async || {
            world.state() == Some(SourceState::Failing)
        })
        .await;
        assert_eq!(problem(&test(&world, &good).await), None);
        for (bad, expected) in [
            (wrong_password, "the sign-in was refused"),
            (
                good.clone().with("certificate_authorities", json!(null)),
                "the TLS handshake failed",
            ),
            // The certificate is for the address only.
            (
                good.clone().with("host", json!("localhost")),
                "the TLS handshake failed",
            ),
            (
                good.clone().with("allow_internal_destination", json!(null)),
                "the host has",
            ),
        ] {
            let steps = test(&world, &bad).await;
            assert!(problem(&steps).unwrap().starts_with(expected), "{steps:?}");
        }
        assert_eq!(source.left().await, 1);
        world.stop().await;
        assert_clean_logs();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres() {
        let source = Postgres::start().await;
        refuses_a_weak_connection(&source).await;
        scenarios::run(&source).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_ten_thousand_with_crashes() {
        scenarios::ten_thousand(&Postgres::start().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mysql() {
        let source = MySql::start().await;
        refuses_a_weak_connection(&source).await;
        scenarios::run(&source).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mysql_ten_thousand_with_crashes() {
        scenarios::ten_thousand(&MySql::start().await).await;
    }

    /// The type of the key decides how it is compared.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn keys_of_every_supported_type() {
        let source = Postgres::start().await;
        let installation = Installation::create().await;
        let mut stored = 0;
        for (table, column, value) in [
            ("k_uuid", "UUID", "gen_random_uuid()"),
            ("k_text", "VARCHAR(40)", "'Order \"1\"'"),
            ("k_int", "INTEGER", "2147483647"),
            ("k_big", "BIGINT", "9007199254740993"),
        ] {
            let sql = format!(
                "CREATE TABLE {table} (id {column} PRIMARY KEY, payload JSONB, status TEXT DEFAULT 'pending',
                   attempts INTEGER DEFAULT 0, available_at BIGINT DEFAULT 0, reason TEXT);
                 GRANT SELECT, UPDATE ON {table} TO {USER};
                 INSERT INTO {table} (id, payload) VALUES ({value}, '{}')",
                message(table).1
            );
            sqlx::raw_sql(AssertSqlSafe(sql))
                .execute(&source.pool)
                .await
                .unwrap();
            let connection = source.connection().with("table", json!(table));
            let world = installation.start(&connection, Mood::Normal).await;
            let sent = format!("SELECT COUNT(*) FROM {table} WHERE status = 'sent'");
            until("the row is sent", async || {
                let sent = sqlx::query_scalar::<_, i64>(AssertSqlSafe(sent.clone()));
                sent.fetch_one(&source.pool).await.unwrap() == 1
            })
            .await;
            stored += 1;
            assert_eq!(installation.messages().await, stored);
            world.stop().await;
        }
    }
}
