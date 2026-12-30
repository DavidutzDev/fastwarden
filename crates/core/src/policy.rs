//! What the organizations' policies ask of this account.

use serde_json::Value;

use crate::{
    GeneratorPolicy, PasswordPolicy, PolicyLimits, Timeout, TimeoutAction, json::Json,
    store::VaultFile,
};

pub fn limits(file: &VaultFile) -> PolicyLimits {
    let mut limits = PolicyLimits::default();
    for policy in &file.policies {
        if policy.flag("enabled") != Some(true) {
            continue;
        }
        let kind = policy.number("type").unwrap_or(-1);
        let organization = policy.id("organizationId");
        let membership = file
            .profile
            .list("organizations")
            .iter()
            .find(|entry| entry.id("id") == organization);
        // An invitation that is not confirmed yet binds nobody.
        let Some(membership) = membership.filter(|entry| {
            entry.flag("enabled").unwrap_or(true) && entry.number("status").unwrap_or(2) == 2
        }) else {
            continue;
        };
        let role = membership.number("type").unwrap_or(2);
        let exempt = match kind {
            // The generator, the PIN and the item types bind everyone.
            2 | 14 | 15 => false,
            9 => role == 0,
            _ => role <= 1,
        };
        if exempt {
            continue;
        }
        let empty = Value::Null;
        let data = policy.part("data").unwrap_or(&empty);
        let on = |name: &str| data.flag(name).unwrap_or(false);
        match kind {
            2 => generator(limits.generator.get_or_insert_default(), data),
            5 => limits.personal_ownership_disabled = true,
            6 => limits.send_disabled = true,
            7 => limits.hide_email_disabled |= on("disableHideEmail"),
            21 => {
                limits.send_disabled |= on("disableSend");
                limits.hide_email_disabled |= on("disableHideEmail");
            }
            9 => {
                let max = match data.text("type") {
                    Some("never") => Timeout::Never,
                    Some("onAppRestart") => Timeout::OnRestart,
                    Some("onSystemLock") => Timeout::OnScreenLock,
                    Some("immediately") => Timeout::Immediately,
                    _ => match data
                        .number("minutes")
                        .and_then(|minutes| minutes.try_into().ok())
                    {
                        Some(minutes) => Timeout::Minutes(minutes),
                        None => Timeout::Never,
                    },
                };
                limits.max_timeout = Some(match limits.max_timeout {
                    Some(other) => limit(other, max),
                    None => max,
                });
                match data.text("action") {
                    Some("lock") if limits.forced_action.is_none() => {
                        limits.forced_action = Some(TimeoutAction::Lock);
                    }
                    Some("logOut") => limits.forced_action = Some(TimeoutAction::SignOut),
                    _ => {}
                }
            }
            10 => limits.export_disabled = true,
            14 => limits.pin_disabled = true,
            15 => {
                // Without a list, the policy means cards.
                let types = data.as_array().map(Vec::as_slice).unwrap_or_default();
                limits.card_type_disabled |=
                    types.is_empty() || types.iter().any(|kind| kind.as_i64() == Some(3));
            }
            _ => {}
        }
    }
    limits
}

/// Several organizations may each ask for something. The strictest wins.
fn generator(into: &mut GeneratorPolicy, data: &Value) {
    let on = |name: &str| data.flag(name).unwrap_or(false);
    let number = |name: &str| {
        data.number(name)
            .and_then(|n| n.try_into().ok())
            .unwrap_or(0)
    };
    let kind = data
        .text("overridePasswordType")
        .or_else(|| data.text("defaultType"));
    if let Some(kind @ ("password" | "passphrase")) = kind
        && into.kind.as_deref() != Some("password")
    {
        into.kind = Some(kind.to_owned());
    }
    into.min_length = into.min_length.max(number("minLength"));
    into.min_numbers = into.min_numbers.max(number("minNumbers"));
    into.min_special = into.min_special.max(number("minSpecial"));
    into.min_words = into.min_words.max(number("minNumberWords"));
    into.upper |= on("useUpper");
    into.lower |= on("useLower");
    into.numbers |= on("useNumbers");
    into.special |= on("useSpecial");
    into.capitalize |= on("capitalize");
    into.include_number |= on("includeNumber");
}

/// The stricter of a choice and a limit.
pub fn limit(choice: Timeout, max: Timeout) -> Timeout {
    // Waiting for an event has no length. Under a limit in minutes it only
    // stays when the limit is an event too.
    let rank = |timeout: Timeout| match timeout {
        Timeout::Immediately => (0, 0),
        Timeout::Minutes(minutes) => (1, minutes),
        Timeout::OnSystemIdle => (2, 0),
        Timeout::OnScreenLock => (3, 0),
        Timeout::OnSleep => (4, 0),
        Timeout::OnRestart => (5, 0),
        Timeout::Never => (6, 0),
    };
    if rank(choice) <= rank(max) {
        choice
    } else {
        max
    }
}

pub fn password_policy(data: &Value) -> Option<PasswordPolicy> {
    let on = |name: &str| data.flag(name).unwrap_or(false);
    let policy = PasswordPolicy {
        min_complexity: data.number("minComplexity").unwrap_or(0).clamp(0, 4) as u8,
        min_length: data
            .number("minLength")
            .and_then(|n| n.try_into().ok())
            .unwrap_or(0),
        require_upper: on("requireUpper"),
        require_lower: on("requireLower"),
        require_numbers: on("requireNumbers"),
        require_special: on("requireSpecial"),
    };
    (policy != PasswordPolicy::default()).then_some(policy)
}

pub fn satisfies(password: &str, email: &str, policy: &PasswordPolicy) -> bool {
    password.chars().count() >= policy.min_length as usize
        && (!policy.require_upper || password.chars().any(char::is_uppercase))
        && (!policy.require_lower || password.chars().any(char::is_lowercase))
        && (!policy.require_numbers || password.chars().any(|c| c.is_ascii_digit()))
        && (!policy.require_special || password.chars().any(|c| "!@#$%^&*".contains(c)))
        && (policy.min_complexity == 0
            || u8::from(zxcvbn::zxcvbn(password, &[email]).score()) >= policy.min_complexity)
}

#[cfg(test)]
mod tests {
    use fastwarden_model::Uuid;
    use serde_json::json;

    use super::*;

    fn file(role: i64, kind: i64, data: Value) -> VaultFile {
        VaultFile {
            profile: json!({"organizations": [{"id": Uuid::nil(), "type": role, "status": 2, "enabled": true}]}),
            policies: vec![
                json!({"organizationId": Uuid::nil(), "type": kind, "enabled": true, "data": data}),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn policies_bind_members_and_spare_owners() {
        let timeout = json!({"minutes": 15, "action": "logOut"});
        let member = limits(&file(2, 9, timeout.clone()));
        assert_eq!(member.max_timeout, Some(Timeout::Minutes(15)));
        assert_eq!(member.forced_action, Some(TimeoutAction::SignOut));
        assert_eq!(limits(&file(0, 9, timeout)), PolicyLimits::default());
        assert!(limits(&file(0, 14, Value::Null)).pin_disabled);
        assert!(!limits(&file(1, 6, Value::Null)).send_disabled);
    }

    #[test]
    fn the_stricter_timeout_wins() {
        let max = Timeout::Minutes(15);
        assert_eq!(limit(Timeout::Never, max), max);
        assert_eq!(limit(Timeout::OnScreenLock, max), max);
        assert_eq!(limit(Timeout::Minutes(5), max), Timeout::Minutes(5));
        assert_eq!(
            limit(Timeout::OnSleep, Timeout::OnRestart),
            Timeout::OnSleep
        );
    }

    #[test]
    fn passwords_are_measured() {
        let policy = PasswordPolicy {
            min_complexity: 3,
            min_length: 12,
            require_upper: true,
            ..Default::default()
        };
        assert!(satisfies("Correct horse battery", "a@b.c", &policy));
        assert!(!satisfies("correct horse battery", "a@b.c", &policy));
        assert!(!satisfies("Password1234", "a@b.c", &policy));
    }
}
