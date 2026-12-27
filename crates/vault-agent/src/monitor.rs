use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingItem {
    pub id: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Default)]
pub struct AgentState {
    pending: Vec<PendingItem>,
    last_attempt: HashMap<String, Instant>,
}

impl AgentState {
    pub fn new(items: Vec<PendingItem>) -> Self {
        Self {
            pending: items,
            last_attempt: HashMap::new(),
        }
    }

    pub fn update_pending(&mut self, items: Vec<PendingItem>) {
        let active: HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
        self.last_attempt
            .retain(|id, _| active.contains(id.as_str()));
        self.pending = items;
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn collect_due(
        &mut self,
        idle: Duration,
        now: Instant,
        retry_cooldown: Duration,
    ) -> Vec<String> {
        let mut due = Vec::new();
        for item in &self.pending {
            if idle < Duration::from_secs(item.timeout_secs) {
                continue;
            }
            let can_retry = self
                .last_attempt
                .get(&item.id)
                .is_none_or(|prev| now.duration_since(*prev) >= retry_cooldown);
            if can_retry {
                self.last_attempt.insert(item.id.clone(), now);
                due.push(item.id.clone());
            }
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_after_cooldown_until_removed() {
        let mut state = AgentState::new(vec![
            PendingItem {
                id: "short".to_owned(),
                timeout_secs: 60,
            },
            PendingItem {
                id: "long".to_owned(),
                timeout_secs: 300,
            },
        ]);
        let t0 = Instant::now();
        let cooldown = Duration::from_secs(30);

        assert!(
            state
                .collect_due(Duration::from_secs(30), t0, cooldown)
                .is_empty()
        );
        assert_eq!(
            state.collect_due(Duration::from_secs(60), t0, cooldown),
            vec!["short"]
        );
        assert!(
            state
                .collect_due(
                    Duration::from_secs(65),
                    t0 + Duration::from_secs(10),
                    cooldown
                )
                .is_empty()
        );
        // After cooldown expires, still-pending item is retried automatically.
        assert_eq!(
            state.collect_due(
                Duration::from_secs(90),
                t0 + Duration::from_secs(31),
                cooldown
            ),
            vec!["short"]
        );
        assert_eq!(
            state.collect_due(
                Duration::from_secs(300),
                t0 + Duration::from_secs(35),
                cooldown
            ),
            vec!["long"]
        );
        state.update_pending(Vec::new());
        assert!(state.is_empty());
    }
}
