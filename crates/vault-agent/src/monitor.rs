use std::collections::HashSet;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingItem {
    pub id: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Default)]
pub struct AgentState {
    pending: Vec<PendingItem>,
    triggered: HashSet<String>,
}

impl AgentState {
    pub fn new(items: Vec<PendingItem>) -> Self {
        Self {
            pending: items,
            triggered: HashSet::new(),
        }
    }

    pub fn update_pending(&mut self, items: Vec<PendingItem>) {
        let active: HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
        self.triggered.retain(|id| active.contains(id.as_str()));
        self.pending = items;
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn collect_due(
        &mut self,
        idle: Duration,
        activity_reset_threshold: Duration,
    ) -> Vec<String> {
        if idle < activity_reset_threshold {
            // User returned; allow retrying items that stayed unlocked (e.g. file in use).
            self.triggered.clear();
            return Vec::new();
        }

        let mut due = Vec::new();
        for item in &self.pending {
            if idle >= Duration::from_secs(item.timeout_secs)
                && self.triggered.insert(item.id.clone())
            {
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
    fn triggers_only_elapsed_items_once_until_activity() {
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
        let threshold = Duration::from_secs(5);

        assert!(
            state
                .collect_due(Duration::from_secs(30), threshold)
                .is_empty()
        );
        assert_eq!(
            state.collect_due(Duration::from_secs(60), threshold),
            vec!["short"]
        );
        assert!(
            state
                .collect_due(Duration::from_secs(90), threshold)
                .is_empty()
        );

        // User moves mouse: retry becomes eligible on the next idle cycle.
        assert!(
            state
                .collect_due(Duration::from_secs(1), threshold)
                .is_empty()
        );
        assert_eq!(
            state.collect_due(Duration::from_secs(300), threshold),
            vec!["short", "long"]
        );
    }

    #[test]
    fn update_pending_drops_removed_ids() {
        let mut state = AgentState::new(vec![PendingItem {
            id: "a".to_owned(),
            timeout_secs: 10,
        }]);
        assert_eq!(
            state.collect_due(Duration::from_secs(15), Duration::from_secs(2)),
            vec!["a"]
        );
        state.update_pending(Vec::new());
        assert!(state.is_empty());
    }
}
