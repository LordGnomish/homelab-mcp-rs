//! Pure one-target promotion transaction model. No I/O, signing, persistence,
//! device commands, authorization claims, or execution. Callers must supply
//! authentically bound intent and independent observations from trusted adapters.
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Release {
    pub source: [u8; 20],
    pub run: u64,
    pub attempt: u64,
    pub service: u32,
    pub image: [u8; 32],
    pub archive: [u8; 32],
    pub sbom: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Apply,
    Rollback,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Intent {
    pub id: u64,
    pub owner: u64,
    pub target: u64,
    pub expected_generation: u64,
    pub operation: Operation,
    pub from: Release,
    pub to: Release,
    pub expires_at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advice {
    pub intent: Intent,
    pub generation: u64,
    pub issued_at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Health {
    Healthy,
    Unhealthy,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationKind {
    Running { release: Release, health: Health },
    RollbackAvailable { release: Release },
    /// Independent evidence from the target boundary: no mutation in flight,
    /// and the execution generation is permanently prevented from mutating again.
    ExecutionFenced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub target: u64,
    pub generation: u64,
    pub intent_id: u64,
    pub inspector: u64,
    pub timestamp: u64,
    pub kind: ObservationKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Auth,
    Target,
    Conflict,
    Expired,
    Replay,
    Full,
    Generation,
    Phase,
    Identity,
    Stale,
    Health,
    Fence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Ready,
    Pending(Advice),
    Blocked(Advice),
}

pub struct Policy {
    owner: u64,
    target: u64,
    inspector: u64,
    executor: u64,
    max_requests: usize,
    generation: u64,
    known_good: Release,
    phase: Phase,
    used: BTreeSet<u64>,
    latest_observation: Option<u64>,
    candidate_observed_unhealthy: bool,
    fenced: bool,
}

impl Policy {
    pub fn new(
        owner: u64,
        target: u64,
        inspector: u64,
        executor: u64,
        max_requests: usize,
        known_good: Release,
    ) -> Result<Self, Error> {
        if owner == 0
            || target == 0
            || inspector == 0
            || executor == 0
            || inspector == executor
            || max_requests == 0
        {
            return Err(Error::Auth);
        }
        Ok(Self {
            owner,
            target,
            inspector,
            executor,
            max_requests,
            generation: 0,
            known_good,
            phase: Phase::Ready,
            used: BTreeSet::new(),
            latest_observation: None,
            candidate_observed_unhealthy: false,
            fenced: false,
        })
    }

    pub fn known_good(&self) -> Release {
        self.known_good
    }
    pub fn ready(&self) -> bool {
        self.phase == Phase::Ready
    }

    fn authenticate(
        &self,
        intent: Intent,
        authenticated_binding: Option<Intent>,
        now: u64,
    ) -> Result<(), Error> {
        if authenticated_binding != Some(intent) || intent.owner != self.owner {
            return Err(Error::Auth);
        }
        if intent.target != self.target {
            return Err(Error::Target);
        }
        if intent.id == 0 || intent.from == intent.to {
            return Err(Error::Identity);
        }
        if now >= intent.expires_at {
            return Err(Error::Expired);
        }
        if self.used.contains(&intent.id) {
            return Err(Error::Replay);
        }
        if self.used.len() >= self.max_requests {
            return Err(Error::Full);
        }
        if intent.expected_generation != self.generation {
            return Err(Error::Generation);
        }
        Ok(())
    }

    fn issue(&mut self, intent: Intent, now: u64) -> Result<Advice, Error> {
        let next = self.generation.checked_add(1).ok_or(Error::Generation)?;
        let advice = Advice {
            intent,
            generation: next,
            issued_at: now,
        };
        self.used.insert(intent.id);
        self.generation = next;
        self.latest_observation = None;
        self.candidate_observed_unhealthy = false;
        self.fenced = false;
        self.phase = Phase::Pending(advice);
        Ok(advice)
    }

    pub fn apply(
        &mut self,
        intent: Intent,
        auth: Option<Intent>,
        now: u64,
    ) -> Result<Advice, Error> {
        self.authenticate(intent, auth, now)?;
        if intent.operation != Operation::Apply || self.phase != Phase::Ready {
            return Err(Error::Phase);
        }
        if intent.from != self.known_good {
            return Err(Error::Identity);
        }
        self.issue(intent, now)
    }

    /// Executor acknowledgment deliberately cannot set known_good, release the
    /// lock, or trigger a new operation. Restart must persist this Pending state;
    /// this in-memory model itself is not crash durable.
    pub fn executor_ack(
        &mut self,
        advice: Advice,
        authenticated_executor: u64,
    ) -> Result<(), Error> {
        if authenticated_executor != self.executor {
            return Err(Error::Auth);
        }
        match self.phase {
            Phase::Pending(active) if active == advice => {
                self.phase = Phase::Blocked(active);
                Ok(())
            }
            Phase::Blocked(active) if active == advice => Ok(()),
            _ => Err(Error::Phase),
        }
    }

    fn active(&self) -> Result<Advice, Error> {
        match self.phase {
            Phase::Pending(a) | Phase::Blocked(a) => Ok(a),
            _ => Err(Error::Phase),
        }
    }

    fn verify_observation(
        &self,
        observation: Observation,
        authenticated_binding: Option<Observation>,
        now: u64,
        intent_id: u64,
        not_before: u64,
    ) -> Result<(), Error> {
        if authenticated_binding != Some(observation) || observation.inspector != self.inspector {
            return Err(Error::Auth);
        }
        if observation.target != self.target {
            return Err(Error::Target);
        }
        if observation.generation != self.generation || observation.intent_id != intent_id {
            return Err(Error::Generation);
        }
        if observation.timestamp < not_before
            || observation.timestamp > now
            || now - observation.timestamp > 30
            || self
                .latest_observation
                .is_some_and(|t| observation.timestamp <= t)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// A target-side fence must reject this generation's late writes and
    /// establish that no write is in flight. Executor acknowledgment alone is
    /// not this evidence. A trusted adapter must independently verify it.
    pub fn fence(
        &mut self,
        observation: Observation,
        auth: Option<Observation>,
        now: u64,
    ) -> Result<(), Error> {
        let active = self.active()?;
        self.verify_observation(observation, auth, now, active.intent.id, active.issued_at)?;
        if self.fenced || observation.kind != ObservationKind::ExecutionFenced {
            return Err(Error::Fence);
        }
        self.latest_observation = Some(observation.timestamp);
        self.fenced = true;
        self.phase = Phase::Blocked(active);
        Ok(())
    }

    /// Inspect the actual target after an acknowledged OR ambiguous operation.
    /// No repeat apply advice is returned, even if the old release is observed.
    pub fn inspect(
        &mut self,
        observation: Observation,
        auth: Option<Observation>,
        now: u64,
    ) -> Result<bool, Error> {
        let active = self.active()?;
        self.verify_observation(observation, auth, now, active.intent.id, active.issued_at)?;
        if !self.fenced {
            return Err(Error::Fence);
        }
        let ObservationKind::Running { release, health } = observation.kind else {
            return Err(Error::Identity);
        };
        if release != active.intent.to && release != self.known_good {
            return Err(Error::Identity);
        }
        self.latest_observation = Some(observation.timestamp);
        if health == Health::Healthy {
            // A fresh independently observed healthy old release resolves a
            // failed/ambiguous attempt without retry. A healthy candidate
            // becomes the new known-good only after this independent check.
            self.known_good = release;
            self.phase = Phase::Ready;
            Ok(true)
        } else {
            self.candidate_observed_unhealthy =
                release == active.intent.to && health == Health::Unhealthy;
            self.phase = Phase::Blocked(active);
            Ok(false)
        }
    }

    /// Rollback advice requires a separately authenticated exact intent,
    /// independent availability check of the prior artifact and a fresh timestamp.
    /// This does not establish that the artifact is running or safe to restore.
    pub fn rollback(
        &mut self,
        intent: Intent,
        auth: Option<Intent>,
        observation: Observation,
        obs_auth: Option<Observation>,
        now: u64,
    ) -> Result<Advice, Error> {
        self.authenticate(intent, auth, now)?;
        let active = self.active()?;
        if intent.operation != Operation::Rollback
            || active.intent.operation != Operation::Apply
            || !matches!(self.phase, Phase::Blocked(_))
        {
            return Err(Error::Phase);
        }
        if !self.fenced || !self.candidate_observed_unhealthy
            || !self
                .latest_observation
                .is_some_and(|t| t <= now && now - t <= 30)
        {
            return Err(Error::Health);
        }
        if intent.from != active.intent.to || intent.to != self.known_good {
            return Err(Error::Identity);
        }
        self.verify_observation(observation, obs_auth, now, intent.id, active.issued_at)?;
        if observation.kind
            != (ObservationKind::RollbackAvailable {
                release: self.known_good,
            })
        {
            return Err(Error::Health);
        }
        self.issue(intent, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn release(n: u8) -> Release {
        Release {
            source: [n; 20],
            run: n as u64,
            attempt: 1,
            service: 1,
            image: [n; 32],
            archive: [n; 32],
            sbom: [n; 32],
        }
    }
    fn policy(cap: usize) -> Policy {
        Policy::new(1, 2, 3, 4, cap, release(1)).unwrap()
    }
    fn intent(id: u64, generation: u64, op: Operation, from: Release, to: Release) -> Intent {
        Intent {
            id,
            owner: 1,
            target: 2,
            expected_generation: generation,
            operation: op,
            from,
            to,
            expires_at: 100,
        }
    }
    fn start(p: &mut Policy) -> Advice {
        let i = intent(1, 0, Operation::Apply, release(1), release(2));
        p.apply(i, Some(i), 10).unwrap()
    }
    fn obs(a: Advice, timestamp: u64, release: Release, health: Health) -> Observation {
        Observation {
            target: 2,
            generation: a.generation,
            intent_id: a.intent.id,
            inspector: 3,
            timestamp,
            kind: ObservationKind::Running { release, health },
        }
    }
    fn fence(p: &mut Policy, a: Advice, timestamp: u64) {
        let o = Observation {
            kind: ObservationKind::ExecutionFenced,
            ..obs(a, timestamp, release(1), Health::Unknown)
        };
        p.fence(o, Some(o), timestamp).unwrap();
    }
    fn bad(p: &mut Policy, a: Advice) {
        fence(p, a, 10);
        let o = obs(a, 11, release(2), Health::Unhealthy);
        assert_eq!(p.inspect(o, Some(o), 11), Ok(false));
    }
    fn rollback_request(a: Advice) -> (Intent, Observation) {
        let i = intent(2, a.generation, Operation::Rollback, release(2), release(1));
        let o = Observation {
            target: 2,
            generation: a.generation,
            intent_id: 2,
            inspector: 3,
            timestamp: 12,
            kind: ObservationKind::RollbackAvailable {
                release: release(1),
            },
        };
        (i, o)
    }
    #[test]
    fn ack_never_promotes() {
        let mut p = policy(4);
        let a = start(&mut p);
        p.executor_ack(a, 4).unwrap();
        assert_eq!(p.known_good(), release(1));
        assert!(!p.ready());
        p.executor_ack(a, 4).unwrap();
    }
    #[test]
    fn independently_healthy_candidate_promotes() {
        let mut p = policy(4);
        let a = start(&mut p);
        fence(&mut p, a, 10);
        let o = obs(a, 11, release(2), Health::Healthy);
        assert_eq!(p.inspect(o, Some(o), 11), Ok(true));
        assert_eq!(p.known_good(), release(2));
        assert!(p.ready());
    }
    #[test]
    fn old_healthy_resolves_ambiguous_without_reapply() {
        let mut p = policy(4);
        let a = start(&mut p);
        fence(&mut p, a, 10);
        let o = obs(a, 11, release(1), Health::Healthy);
        assert_eq!(p.inspect(o, Some(o), 11), Ok(true));
        assert_eq!(p.known_good(), release(1));
        assert_eq!(p.apply(a.intent, Some(a.intent), 12), Err(Error::Replay));
    }
    #[test]
    fn lock_rejects_second_apply() {
        let mut p = policy(4);
        let a = start(&mut p);
        let i = intent(2, a.generation, Operation::Apply, release(1), release(3));
        assert_eq!(p.apply(i, Some(i), 11), Err(Error::Phase));
    }
    #[test]
    fn stale_future_and_unbound_observations_denied() {
        let mut p = policy(4);
        let a = start(&mut p);
        for (stamp, now) in [(9, 11), (11, 50), (20, 19)] {
            let o = obs(a, stamp, release(2), Health::Healthy);
            assert_eq!(p.inspect(o, Some(o), now), Err(Error::Stale));
        }
        let o = obs(a, 11, release(2), Health::Healthy);
        assert_eq!(p.inspect(o, None, 11), Err(Error::Auth));
        assert_eq!(p.known_good(), release(1));
    }
    #[test]
    fn target_and_generation_binding() {
        let mut p = policy(4);
        let a = start(&mut p);
        let mut o = obs(a, 11, release(2), Health::Healthy);
        o.target = 5;
        assert_eq!(p.inspect(o, Some(o), 11), Err(Error::Target));
        o.target = 2;
        o.generation = 0;
        assert_eq!(p.inspect(o, Some(o), 11), Err(Error::Generation));
    }
    #[test]
    fn wrong_owner_even_with_matching_auth() {
        let mut p = policy(4);
        let mut i = intent(1, 0, Operation::Apply, release(1), release(2));
        i.owner = 8;
        assert_eq!(p.apply(i, Some(i), 10), Err(Error::Auth));
        i.owner = 1;
        assert_eq!(p.apply(i, None, 10), Err(Error::Auth));
        let other = Intent {
            to: release(3),
            ..i
        };
        assert_eq!(p.apply(i, Some(other), 10), Err(Error::Auth));
    }
    #[test]
    fn replay_capacity_not_evicted() {
        let mut p = policy(1);
        let a = start(&mut p);
        fence(&mut p, a, 10);
        let o = obs(a, 11, release(1), Health::Healthy);
        p.inspect(o, Some(o), 11).unwrap();
        let i = intent(2, a.generation, Operation::Apply, release(1), release(3));
        assert_eq!(p.apply(i, Some(i), 12), Err(Error::Full));
        assert_eq!(p.apply(a.intent, Some(a.intent), 12), Err(Error::Replay));
    }
    #[test]
    fn rollback_requires_candidate_observation_and_fresh_auth() {
        let mut p = policy(4);
        let a = start(&mut p);
        p.executor_ack(a, 4).unwrap();
        let (i, o) = rollback_request(a);
        assert_eq!(p.rollback(i, Some(i), o, Some(o), 12), Err(Error::Health));
        bad(&mut p, a);
        assert_eq!(p.rollback(i, None, o, Some(o), 12), Err(Error::Auth));
        assert_eq!(p.rollback(i, Some(i), o, None, 12), Err(Error::Auth));
        assert_eq!(p.rollback(i, Some(i), o, Some(o), 100), Err(Error::Expired));
    }
    #[test]
    fn rollback_ack_requires_post_health() {
        let mut p = policy(4);
        let a = start(&mut p);
        bad(&mut p, a);
        let (i, o) = rollback_request(a);
        let r = p.rollback(i, Some(i), o, Some(o), 12).unwrap();
        assert!(!p.ready());
        p.executor_ack(r, 4).unwrap();
        assert!(!p.ready());
        fence(&mut p, r, 12);
        let final_o = obs(r, 13, release(1), Health::Healthy);
        assert_eq!(p.inspect(final_o, Some(final_o), 13), Ok(true));
        assert!(p.ready());
        assert_eq!(p.known_good(), release(1));
    }
    #[test]
    fn old_generation_and_ambiguous_health_cannot_promote() {
        let mut p = policy(4);
        let a = start(&mut p);
        fence(&mut p, a, 10);
        let o = obs(a, 11, release(2), Health::Unknown);
        assert_eq!(p.inspect(o, Some(o), 11), Ok(false));
        assert!(!p.ready());
        let (i, o) = rollback_request(a);
        assert_eq!(p.rollback(i, Some(i), o, Some(o), 12), Err(Error::Health));
        let o = obs(a, 12, release(2), Health::Unhealthy);
        p.inspect(o, Some(o), 12).unwrap();
        let (i, mut o) = rollback_request(a);
        o.timestamp = 13;
        let r = p.rollback(i, Some(i), o, Some(o), 13).unwrap();
        let o = obs(a, 14, release(2), Health::Healthy);
        assert_eq!(p.inspect(o, Some(o), 14), Err(Error::Generation));
        assert!(!p.ready());
        assert_eq!(r.generation, 2);
    }
    #[test]
    fn stale_health_duplicate_cannot_overwrite() {
        let mut p = policy(4);
        let a = start(&mut p);
        bad(&mut p, a);
        let stale = obs(a, 11, release(2), Health::Healthy);
        assert_eq!(p.inspect(stale, Some(stale), 12), Err(Error::Stale));
        assert_eq!(p.known_good(), release(1));
    }
    #[test]
    fn wrong_executor_or_inspector_denied() {
        let mut p = policy(4);
        let a = start(&mut p);
        assert_eq!(p.executor_ack(a, 44), Err(Error::Auth));
        let mut o = obs(a, 11, release(2), Health::Healthy);
        o.inspector = 4;
        assert_eq!(p.inspect(o, Some(o), 11), Err(Error::Auth));
    }
    #[test]
    fn old_or_candidate_health_without_fence_never_unlocks() {
        let mut p = policy(4);
        let a = start(&mut p);
        for release_id in [1, 2] {
            let o = obs(a, 11, release(release_id), Health::Healthy);
            assert_eq!(p.inspect(o, Some(o), 11), Err(Error::Fence));
        }
        p.executor_ack(a, 4).unwrap();
        let o = obs(a, 12, release(1), Health::Healthy);
        assert_eq!(p.inspect(o, Some(o), 12), Err(Error::Fence));
        let next = intent(2, a.generation, Operation::Apply, release(1), release(3));
        assert_eq!(p.apply(next, Some(next), 12), Err(Error::Phase));
        assert!(!p.ready());
    }
    #[test]
    fn fence_must_be_authenticated_exact_current_and_fresh() {
        let mut p = policy(4);
        let a = start(&mut p);
        let o = Observation { kind: ObservationKind::ExecutionFenced,
            ..obs(a, 11, release(1), Health::Unknown) };
        assert_eq!(p.fence(o, None, 11), Err(Error::Auth));
        assert_eq!(p.fence(o, Some(o), 10), Err(Error::Stale));
        let wrong = Observation { generation: 0, ..o };
        assert_eq!(p.fence(wrong, Some(wrong), 11), Err(Error::Generation));
        let wrong = Observation { target: 9, ..o };
        assert_eq!(p.fence(wrong, Some(wrong), 11), Err(Error::Target));
        let wrong = obs(a, 11, release(1), Health::Healthy);
        assert_eq!(p.fence(wrong, Some(wrong), 11), Err(Error::Fence));
        assert!(!p.ready());
        assert_eq!(p.fence(o, Some(o), 11), Ok(()));
        let same = obs(a, 11, release(2), Health::Healthy);
        assert_eq!(p.inspect(same, Some(same), 11), Err(Error::Stale));
        let fresh = obs(a, 12, release(2), Health::Healthy);
        assert_eq!(p.inspect(fresh, Some(fresh), 12), Ok(true));
    }
    #[test]
    fn rollback_generation_requires_its_own_fence() {
        let mut p = policy(4);
        let a = start(&mut p);
        bad(&mut p, a);
        let (i, o) = rollback_request(a);
        let r = p.rollback(i, Some(i), o, Some(o), 12).unwrap();
        let h = obs(r, 13, release(1), Health::Healthy);
        assert_eq!(p.inspect(h, Some(h), 13), Err(Error::Fence));
        let stale = Observation { kind: ObservationKind::ExecutionFenced,
            ..obs(a, 13, release(1), Health::Unknown) };
        assert_eq!(p.fence(stale, Some(stale), 13), Err(Error::Generation));
        fence(&mut p, r, 13);
        let h = obs(r, 14, release(1), Health::Healthy);
        assert_eq!(p.inspect(h, Some(h), 14), Ok(true));
    }
    #[test]
    fn generation_overflow_no_state_change() {
        let mut p = policy(4);
        p.generation = u64::MAX;
        let i = intent(1, u64::MAX, Operation::Apply, release(1), release(2));
        assert_eq!(p.apply(i, Some(i), 10), Err(Error::Generation));
        assert!(p.ready());
        assert!(p.used.is_empty());
    }
}
