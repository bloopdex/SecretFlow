//! The rotation state machine (ADR-008), as a pure transition function. The service persists each state; this module
//! decides which steps are legal, so the rules exist in exactly one place.

use crate::error::Error;
use crate::model::RotationState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Make the staged version current; the old one becomes `previous` (overlap window opens).
    Promote,
    /// The consumer registry shows evidence for the new version from every registered consumer.
    AllAdopted,
    /// A consumer lost its evidence (newly registered consumer) — back to waiting.
    AdoptionIncomplete,
    /// Revoke the old version. `forced` skips the adoption gate (audited with a reason).
    RevokeOld { forced: bool },
    /// Abandon: revoke the new version and restore the old one as current.
    Cancel,
}

pub fn is_open(s: RotationState) -> bool {
    !matches!(s, RotationState::Completed | RotationState::Cancelled)
}

/// Returns the next state, or `Ok(None)` when the step is a no-op in this state (idempotent retry).
pub fn transition(state: RotationState, step: Step) -> Result<Option<RotationState>, Error> {
    use RotationState::*;
    let next = match (state, step) {
        (Staged, Step::Promote) => Adopting,
        (Adopting | Adopted, Step::Promote) => return Ok(None),

        (Adopting, Step::AllAdopted) => Adopted,
        (Adopted, Step::AllAdopted) => return Ok(None),
        (Adopted, Step::AdoptionIncomplete) => Adopting,
        (Adopting, Step::AdoptionIncomplete) => return Ok(None),

        (Adopted, Step::RevokeOld { .. }) => Completed,
        (Adopting, Step::RevokeOld { forced: true }) => Completed,
        (Adopting, Step::RevokeOld { forced: false }) => {
            return Err(Error::conflict(
                "adoption_incomplete",
                "not every registered consumer has evidence for the new version; wait, or force with a reason",
            ));
        }
        (Staged, Step::RevokeOld { .. }) => {
            return Err(Error::conflict(
                "not_promoted",
                "promote the new version before revoking the old one",
            ));
        }
        (Completed, Step::RevokeOld { .. }) => return Ok(None),

        (Staged | Adopting | Adopted, Step::Cancel) => Cancelled,
        (Cancelled, Step::Cancel) => return Ok(None),

        (Completed | Cancelled, _) | (Staged, Step::AllAdopted | Step::AdoptionIncomplete) => {
            return Err(Error::conflict(
                "rotation_state",
                format!("rotation is {state}; {step:?} is not possible"),
            ));
        }
    };
    Ok(Some(next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use RotationState::*;

    const STEPS: [Step; 6] = [
        Step::Promote,
        Step::AllAdopted,
        Step::AdoptionIncomplete,
        Step::RevokeOld { forced: false },
        Step::RevokeOld { forced: true },
        Step::Cancel,
    ];

    #[test]
    fn happy_path() {
        let s = transition(Staged, Step::Promote).unwrap().unwrap();
        let s = transition(s, Step::AllAdopted).unwrap().unwrap();
        assert_eq!(
            transition(s, Step::RevokeOld { forced: false }).unwrap(),
            Some(Completed)
        );
    }

    #[test]
    fn revocation_is_gated_unless_forced() {
        assert_eq!(
            transition(Adopting, Step::RevokeOld { forced: false })
                .unwrap_err()
                .code,
            "adoption_incomplete"
        );
        assert_eq!(
            transition(Adopting, Step::RevokeOld { forced: true }).unwrap(),
            Some(Completed)
        );
        assert!(transition(Staged, Step::RevokeOld { forced: true }).is_err());
    }

    #[test]
    fn terminal_states_stay_terminal() {
        for st in [Completed, Cancelled] {
            for step in STEPS {
                if let Ok(Some(n)) = transition(st, step) {
                    panic!("{st} --{step:?}--> {n}");
                }
            }
        }
    }

    #[test]
    fn every_step_is_idempotent() {
        // Applying a step twice never moves further than applying it once.
        for st in RotationState::ALL {
            for step in STEPS {
                if let Ok(Some(n)) = transition(*st, step) {
                    assert!(
                        matches!(transition(n, step), Ok(None) | Err(_)),
                        "{st} --{step:?}--> {n} then moves again"
                    );
                }
            }
        }
    }
}
