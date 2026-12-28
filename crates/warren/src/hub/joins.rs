//! Devices that join with a code. One that is told so has to be in the database for
//! good, and a slow disk takes a while for each write. So whoever arrives while the
//! hub writes waits for the next write, and that is one for all of them.

use std::sync::Mutex as StdMutex;

use tokio::sync::{oneshot, Mutex};
use tokio::time::{sleep_until, Duration, Instant};

use crate::store::{Joined, Joining, Store};

/// The database is left alone after a write for as long as the write took, so that
/// logins get their turn, but not for longer than this.
const LONGEST_REST: Duration = Duration::from_millis(100);

/// None if it could not be written down.
type Answer = Option<Joined>;

pub(super) struct Joins {
    waiting: StdMutex<Vec<(Joining, oneshot::Sender<Answer>)>>,
    /// Held by whoever writes for everybody. When the next write may begin.
    turn: Mutex<Instant>,
}

impl Joins {
    pub fn new() -> Self {
        Joins {
            waiting: StdMutex::new(Vec::new()),
            turn: Mutex::new(Instant::now()),
        }
    }

    /// Let a device in. It is in the database once this says so.
    pub async fn join(&self, store: &Store, device: Joining) -> Answer {
        let (tell, mut told) = oneshot::channel();
        self.waiting.lock().unwrap().push((device, tell));
        let mut next = tokio::select! {
            biased;
            answer = &mut told => return answer.ok().flatten(),
            turn = self.turn.lock() => turn,
        };
        // If this task ends here, the next one writes for its device too.
        sleep_until(*next).await;
        let waiting = std::mem::take(&mut *self.waiting.lock().unwrap());
        let (devices, tell): (Vec<_>, Vec<_>) = waiting.into_iter().unzip();
        let began = Instant::now();
        let answers = write(store, &devices);
        *next = Instant::now() + began.elapsed().min(LONGEST_REST);
        for (tell, answer) in tell.into_iter().zip(answers) {
            let _ = tell.send(answer);
        }
        drop(next);
        told.await.ok().flatten()
    }
}

fn write(store: &Store, devices: &[Joining]) -> Vec<Answer> {
    match store.join(devices) {
        Ok(joined) => joined.into_iter().map(Some).collect(),
        // One of them must not keep the others out.
        Err(_) if devices.len() > 1 => devices
            .iter()
            .flat_map(|device| write(store, std::slice::from_ref(device)))
            .collect(),
        Err(error) => {
            tracing::warn!(%error, "could not write down that a device joined");
            vec![None; devices.len()]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn device(key: &str, name: &str, token: &str) -> Joining {
        Joining {
            pubkey: key.into(),
            name: name.into(),
            token: token.into(),
        }
    }

    fn store_with_code() -> Arc<Store> {
        let store = Arc::new(Store::open(":memory:").unwrap());
        store.add_token("code", "home").unwrap();
        store
    }

    #[tokio::test(start_paused = true)]
    async fn devices_that_arrive_during_a_write_share_the_next_one() {
        let store = store_with_code();
        let joins = Arc::new(Joins::new());
        // As if a write had just ended that took 50 ms.
        *joins.turn.lock().await = Instant::now() + Duration::from_millis(50);
        let began = Instant::now();
        let mut tasks = tokio::task::JoinSet::new();
        for n in 0..100 {
            let (joins, store) = (joins.clone(), store.clone());
            tasks.spawn(async move {
                let device = device(&format!("key-{n}"), &format!("dev-{}", n / 2), "code");
                joins.join(&store, device).await
            });
        }
        let mut answers = Vec::new();
        while let Some(answer) = tasks.join_next().await {
            answers.push(answer.unwrap().unwrap());
        }
        assert_eq!(began.elapsed().as_millis(), 50);
        let count = |which| answers.iter().filter(|it| **it == which).count();
        assert_eq!((count(Joined::Yes), count(Joined::NameTaken)), (50, 50));
        assert_eq!(store.list_nodes().unwrap().len(), 50);
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_hangs_up_does_not_keep_the_others_waiting() {
        let store = store_with_code();
        let joins = Arc::new(Joins::new());
        *joins.turn.lock().await = Instant::now() + Duration::from_millis(50);
        let join = |n: u32| {
            let (joins, store) = (joins.clone(), store.clone());
            tokio::spawn(async move {
                let device = device(&format!("key-{n}"), &format!("dev-{n}"), "code");
                joins.join(&store, device).await
            })
        };
        let tasks: Vec<_> = (0..5).map(join).collect();
        tokio::time::sleep(Duration::from_millis(10)).await;
        // The first is the one that would have written, the others wait for it.
        tasks[0].abort();
        tasks[3].abort();
        for (n, task) in tasks.into_iter().enumerate() {
            match n {
                0 | 3 => assert!(task.await.unwrap_err().is_cancelled()),
                _ => assert_eq!(task.await.unwrap(), Some(Joined::Yes)),
            }
        }
    }

    #[tokio::test]
    async fn nobody_is_let_in_who_could_not_be_written_down() {
        let store = store_with_code();
        let joins = Joins::new();
        let refuse = "CREATE TRIGGER refuse BEFORE INSERT ON node_keys WHEN NEW.name = 'bad'
                      BEGIN SELECT RAISE(ABORT, 'no'); END";
        store.execute_for_tests(refuse);
        let devices = [
            device("a", "good", "code"),
            device("b", "bad", "code"),
            device("c", "fine", "code"),
            device("d", "other", "another code"),
        ];
        let [a, b, c, d] = devices.map(|device| joins.join(&store, device));
        let answers = tokio::join!(a, b, c, d);
        let yes = Some(Joined::Yes);
        assert_eq!(answers, (yes, None, yes, Some(Joined::CodeGone)));
        let names: Vec<_> = store.list_nodes().unwrap();
        let mut names: Vec<_> = names.into_iter().map(|node| node.name).collect();
        names.sort();
        assert_eq!(names, ["fine", "good"]);
    }
}
