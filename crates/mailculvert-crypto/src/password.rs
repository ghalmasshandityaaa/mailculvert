//! Password hashing with Argon2id.

use std::sync::Arc;

use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher as _, PasswordVerifier, Version,
};
use aws_lc_rs::rand;
use tokio::{sync::Semaphore, task};

use crate::Secret;

/// OWASP Password Storage Cheat Sheet, read on 2026-12-25: 19 MiB, 2 passes, 1 lane.
const PARAMS: Params = match Params::new(19 * 1024, 2, 1, Some(32)) {
    Ok(params) => params,
    Err(_) => Params::DEFAULT,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    #[error("the stored password hash is damaged")]
    Malformed,
    #[error("the system random source failed")]
    Entropy,
    #[error("password hashing is not available")]
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// `rehash_due`: hash the password again and store that, because the parameters have changed since.
    Accepted {
        rehash_due: bool,
    },
    Rejected,
}

/// Hashes on blocking threads, a bounded number at once. Each hash uses 19 MiB, so the bound also bounds memory.
#[derive(Clone, Debug)]
pub struct PasswordHasher {
    permits: Arc<Semaphore>,
}

fn argon2() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, PARAMS)
}

fn hash(password: &[u8]) -> Result<String, PasswordError> {
    let mut salt = [0; 16];
    rand::fill(&mut salt).map_err(|_| PasswordError::Entropy)?;
    match argon2().hash_password_with_salt(password, &salt) {
        Ok(hash) => Ok(hash.to_string()),
        Err(_) => Err(PasswordError::Unavailable),
    }
}

fn verify(password: &[u8], stored: &str) -> Result<Verdict, PasswordError> {
    let stored = PasswordHash::new(stored).map_err(|_| PasswordError::Malformed)?;
    match argon2().verify_password(password, &stored) {
        Ok(()) => Ok(Verdict::Accepted {
            rehash_due: rehash_due(&stored),
        }),
        Err(argon2::password_hash::Error::PasswordInvalid) => Ok(Verdict::Rejected),
        Err(_) => Err(PasswordError::Malformed),
    }
}

fn rehash_due(stored: &PasswordHash) -> bool {
    let current = Params::try_from(stored).is_ok_and(|params| params == PARAMS);
    !current
        || stored.algorithm != Algorithm::Argon2id.ident()
        || stored.version != Some(Version::V0x13.into())
}

impl PasswordHasher {
    pub fn new(at_once: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(at_once)),
        }
    }

    pub async fn hash(&self, password: Secret<String>) -> Result<String, PasswordError> {
        self.run(move || hash(password.expose().as_bytes())).await
    }

    /// Pass `None` for an unknown user or one without a password: it takes as long as a wrong password.
    pub async fn verify(
        &self,
        password: Secret<String>,
        stored: Option<String>,
    ) -> Result<Verdict, PasswordError> {
        self.run(move || match stored {
            Some(stored) => verify(password.expose().as_bytes(), &stored),
            None => hash(password.expose().as_bytes()).map(|_| Verdict::Rejected),
        })
        .await
    }

    /// The permit moves into the task, so a caller that gives up does not raise the number running at once.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, PasswordError> + Send + 'static,
    ) -> Result<T, PasswordError> {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| PasswordError::Unavailable)?;
        task::spawn_blocking(move || {
            let result = work();
            drop(permit);
            result
        })
        .await
        .map_err(|_| PasswordError::Unavailable)?
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };

    use argon2::{AssociatedData, ParamsBuilder};

    use super::*;
    use crate::testing::hex;

    fn secret(text: &str) -> Secret<String> {
        Secret::new(text.to_owned())
    }

    /// RFC 9106, section 5.3.
    #[test]
    fn argon2id_matches_the_published_vector() {
        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(AssociatedData::new(&[4; 12]).unwrap())
            .build()
            .unwrap();
        let argon2 =
            Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut out = [0; 32];
        argon2
            .hash_password_into(&[1; 32], &[2; 16], &mut out)
            .unwrap();
        assert_eq!(
            out.as_slice(),
            hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        );
    }

    #[tokio::test]
    async fn verifies_with_current_parameters() {
        let hasher = PasswordHasher::new(2);
        let stored = hasher.hash(secret("correct horse")).await.unwrap();
        assert!(
            stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{stored}"
        );
        assert_ne!(stored, hasher.hash(secret("correct horse")).await.unwrap());
        let verify =
            |password, stored: &str| hasher.verify(secret(password), Some(stored.to_owned()));
        assert_eq!(
            verify("correct horse", &stored).await,
            Ok(Verdict::Accepted { rehash_due: false })
        );
        assert_eq!(
            verify("correct horsf", &stored).await,
            Ok(Verdict::Rejected)
        );
        assert_eq!(
            hasher.verify(secret("correct horse"), None).await,
            Ok(Verdict::Rejected)
        );
        assert_eq!(
            verify("correct horse", "$argon2id$garbage").await,
            Err(PasswordError::Malformed)
        );
        assert_eq!(
            verify("correct horse", "").await,
            Err(PasswordError::Malformed)
        );
    }

    #[test]
    fn reports_when_a_rehash_is_due() {
        let old = |algorithm, version, memory, passes| {
            let params = Params::new(memory, passes, 1, Some(32)).unwrap();
            Argon2::new(algorithm, version, params)
                .hash_password_with_salt(b"pw", &[1; 16])
                .unwrap()
                .to_string()
        };
        for stored in [
            old(Algorithm::Argon2id, Version::V0x13, 1024, 2),
            old(Algorithm::Argon2id, Version::V0x13, 19 * 1024, 1),
            old(Algorithm::Argon2id, Version::V0x10, 19 * 1024, 2),
            old(Algorithm::Argon2i, Version::V0x13, 19 * 1024, 2),
        ] {
            assert_eq!(
                verify(b"pw", &stored),
                Ok(Verdict::Accepted { rehash_due: true }),
                "{stored}"
            );
        }
    }

    #[tokio::test]
    async fn runs_a_bounded_number_at_once_even_when_callers_give_up() {
        let hasher = PasswordHasher::new(1);
        let running = Arc::new(AtomicUsize::new(0));
        let (started, wait_started) = mpsc::channel();
        let (release, wait_release) = mpsc::channel::<()>();
        let counter = running.clone();
        let first = tokio::spawn({
            let hasher = hasher.clone();
            async move {
                hasher
                    .run(move || {
                        counter.fetch_add(1, Ordering::SeqCst);
                        started.send(()).unwrap();
                        wait_release.recv().unwrap();
                        counter.fetch_sub(1, Ordering::SeqCst);
                        Ok(())
                    })
                    .await
            }
        });
        task::spawn_blocking(move || wait_started.recv().unwrap())
            .await
            .unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert_eq!(hasher.permits.available_permits(), 0);
        release.send(()).unwrap();
        let seen = hasher.run(move || Ok(running.load(Ordering::SeqCst))).await;
        assert_eq!(seen, Ok(0));
    }

    #[test]
    fn an_error_does_not_contain_the_password_or_the_hash() {
        let error = verify(b"canary", "$argon2id$canary").unwrap_err();
        assert!(!format!("{error:?} {error}").contains("canary"));
    }
}
