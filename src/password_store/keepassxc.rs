use super::attribute::{Attribute, FieldKind};
use super::{Entry, totp::TotpSettings};
use keepass::db::Entry as KeepassEntry;
use keepass::db::GroupRef;
use keepass::db::fields as kp_fields;

fn is_auto_type_enabled(entry: &KeepassEntry) -> bool {
    entry
        .autotype
        .as_ref()
        .is_none_or(|autotype| autotype.enabled)
}

fn is_reserved_field(name: &str) -> bool {
    kp_fields::KNOWN_FIELDS.contains(&name) || name == kp_fields::OTP
}

pub fn get_attributes(entry: &KeepassEntry) -> Vec<Attribute> {
    let mut attributes: Vec<Attribute> = entry
        .fields
        .iter()
        .filter(|(name, _)| !is_reserved_field(name))
        .map(|(name, value)| Attribute {
            kind: FieldKind::Custom(name.clone()),
            protected: value.is_protected(),
            value: value.get().clone(),
        })
        .collect();
    attributes.sort_by(|left, right| left.kind.name().cmp(right.kind.name()));
    attributes
}

pub fn get_entries(
    group: &GroupRef<'_>,
    prefix: &str,
    auto_type_enabled: bool,
    searchable: bool,
) -> Vec<Entry> {
    // auto_type_enabled/searchable is inherited from the parent group unless it's overwritten
    let auto_type_enabled = group.enable_autotype.unwrap_or(auto_type_enabled);
    let searchable = group.enable_searching.unwrap_or(searchable);

    // Entries directly in this group
    let entries = group
        .entries()
        .filter(|_| searchable)
        .map(|raw_entry| Entry {
            path: format!("{prefix}{}", raw_entry.get_title().unwrap_or("")),
            password: Attribute::from_keepass(&raw_entry, FieldKind::Password),
            username: Attribute::from_keepass(&raw_entry, FieldKind::Username),
            url: Attribute::from_keepass(&raw_entry, FieldKind::Url),
            attributes: get_attributes(&raw_entry),
            totp_settings: TotpSettings::resolve(&raw_entry),
            private: !auto_type_enabled || !is_auto_type_enabled(&raw_entry),
        });

    // Recursively get the entries in all child groups
    let children = group.groups().flat_map(|child_group| {
        get_entries(
            &child_group,
            &format!("{prefix}{}/", child_group.name),
            auto_type_enabled,
            searchable,
        )
    });

    let mut entries: Vec<Entry> = entries.chain(children).collect();
    // Technically there's a bit of duplicated work here as the sorting and deduping happens for every group
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    entries.dedup_by(|left, right| left.path == right.path);
    entries
}
