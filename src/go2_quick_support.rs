use base::config::keys;
use hbb_common::config::{
    APP_NAME, BUILTIN_SETTINGS, HARD_SETTINGS, OVERWRITE_LOCAL_SETTINGS, OVERWRITE_SETTINGS,
    PROD_RENDEZVOUS_SERVER,
};

pub const PRODUCT_NAME: &str = "Go2QuickSupport";
pub const PRODUCT_VERSION: &str = match option_env!("GO2QS_VERSION") {
    Some(value) => value,
    None => env!("CARGO_PKG_VERSION"),
};
pub const HBBS_HOST: &str = match option_env!("GO2QS_HBBS_HOST") {
    Some(value) => value,
    None => "",
};
pub const HBBR_HOST: &str = match option_env!("GO2QS_HBBR_HOST") {
    Some(value) => value,
    None => "",
};
pub const SERVER_PUBLIC_KEY: &str = match option_env!("GO2QS_SERVER_PUBLIC_KEY") {
    Some(value) => value,
    None => "",
};
pub const AUDIT_BASE_URL: &str = match option_env!("GO2QS_AUDIT_BASE_URL") {
    Some(value) => value,
    None => "",
};
const AUDIT_TOKEN: &str = match option_env!("GO2QS_AUDIT_TOKEN") {
    Some(value) => value,
    None => "",
};

pub fn audit_url(kind: &str) -> String {
    format!(
        "{}/api/audit/{}",
        AUDIT_BASE_URL.trim_end_matches('/'),
        kind
    )
}

pub fn audit_authorization_header() -> String {
    format!("Authorization: Bearer {}", AUDIT_TOKEN)
}

pub fn apply_build_policy() {
    *APP_NAME.write().unwrap() = PRODUCT_NAME.to_owned();
    *PROD_RENDEZVOUS_SERVER.write().unwrap() = HBBS_HOST.to_owned();

    HARD_SETTINGS
        .write()
        .unwrap()
        .insert("conn-type".to_owned(), "incoming".to_owned());

    let mut settings = OVERWRITE_SETTINGS.write().unwrap();
    settings.insert(
        keys::OPTION_CUSTOM_RENDEZVOUS_SERVER.to_owned(),
        HBBS_HOST.to_owned(),
    );
    settings.insert(keys::OPTION_RELAY_SERVER.to_owned(), HBBR_HOST.to_owned());
    settings.insert(keys::OPTION_KEY.to_owned(), SERVER_PUBLIC_KEY.to_owned());
    settings.insert(keys::OPTION_API_SERVER.to_owned(), String::new());
    settings.insert(
        keys::OPTION_VERIFICATION_METHOD.to_owned(),
        "use-temporary-password".to_owned(),
    );
    settings.insert(keys::OPTION_APPROVE_MODE.to_owned(), "both".to_owned());
    settings.insert(
        keys::OPTION_TEMPORARY_PASSWORD_LENGTH.to_owned(),
        "8".to_owned(),
    );
    settings.insert(keys::OPTION_ENABLE_CLIPBOARD.to_owned(), "Y".to_owned());
    settings.insert(
        keys::OPTION_ENABLE_FILE_TRANSFER.to_owned(),
        "Y".to_owned(),
    );
    settings.insert(keys::OPTION_ENABLE_TUNNEL.to_owned(), "N".to_owned());
    settings.insert("allow-hide-cm".to_owned(), "N".to_owned());

    OVERWRITE_LOCAL_SETTINGS
        .write()
        .unwrap()
        .insert(keys::OPTION_LANGUAGE.to_owned(), "it".to_owned());

    let mut builtin = BUILTIN_SETTINGS.write().unwrap();
    for (key, value) in [
        ("go2-quicksupport", "Y"),
        ("disable-settings", "Y"),
        ("disable-installation", "Y"),
        ("disable-change-permanent-password", "Y"),
        ("disable-change-id", "Y"),
        ("hide-server-settings", "Y"),
        ("hide-proxy-settings", "Y"),
        ("hide-websocket-settings", "Y"),
        ("hide-tray", "Y"),
        ("hide-stop-service", "Y"),
        ("enable-perm-change-in-accept-window", "N"),
        ("allow-https-21114", "N"),
        ("api-server", ""),
    ] {
        builtin.insert(key.to_owned(), value.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_policy_is_incoming_attended_and_self_hosted() {
        apply_build_policy();
        assert_eq!(APP_NAME.read().unwrap().as_str(), PRODUCT_NAME);
        assert_eq!(
            HARD_SETTINGS
                .read()
                .unwrap()
                .get("conn-type")
                .map(String::as_str),
            Some("incoming")
        );
        assert_eq!(
            OVERWRITE_SETTINGS
                .read()
                .unwrap()
                .get(keys::OPTION_VERIFICATION_METHOD)
                .map(String::as_str),
            Some("use-temporary-password")
        );
        assert_eq!(
            OVERWRITE_SETTINGS
                .read()
                .unwrap()
                .get(keys::OPTION_APPROVE_MODE)
                .map(String::as_str),
            Some("both")
        );
        assert_eq!(
            BUILTIN_SETTINGS
                .read()
                .unwrap()
                .get("disable-change-permanent-password")
                .map(String::as_str),
            Some("Y")
        );
    }

    #[test]
    fn audit_endpoint_uses_the_dedicated_collector() {
        assert_eq!(
            audit_url("conn"),
            format!("{}/api/audit/conn", AUDIT_BASE_URL.trim_end_matches('/'))
        );
        assert!(audit_authorization_header().starts_with("Authorization: Bearer "));
    }
}
