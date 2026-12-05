use std::time::{Duration, Instant};

use crate::password_store::{Attribute, DbSettings, Entry, FieldKind, PasswordStore, UnlockError};

use crate::ui;

const KEEP_ENTRY_ACTIVE_FOR: Duration = Duration::from_secs(10);

enum FieldAction {
    EntrySelected(FieldSelection),
    Back,
}

struct FieldSelection {
    selected_at: Instant,
}

#[derive(Clone)]
pub struct EntrySelection {
    entry_path: String,
    selected_at: Instant,
}

fn unlock_store(locked_store: &DbSettings) -> Result<PasswordStore, UnlockError> {
    let Some(password) = ui::get_db_password() else {
        return Err(UnlockError::WrongPassword(String::from(
            "No password given",
        )));
    };

    PasswordStore::new(
        locked_store.db_path.clone(),
        locked_store.key_file_path.clone(),
        password,
    )
}

pub fn select_entry(
    store: &mut Option<PasswordStore>,
    locked_store: &DbSettings,
    previous_selection: &Option<EntrySelection>,
    include_private: bool,
) -> Result<Option<EntrySelection>, String> {
    let store = match store {
        Some(store) => store,
        None => store.insert(
            unlock_store(locked_store).map_err(|err| format!("Couldn't unlock db: {err}"))?,
        ),
    };

    store.ensure_fresh().map_err(|_| "Failed to refresh db")?;

    let mut entries = store.visible_entries(include_private);

    // If there was a recent previous selection, show it right away
    if let Some(selection) = previous_selection.as_ref()
        && selection.selected_at.elapsed() < KEEP_ENTRY_ACTIVE_FOR
    {
        let previous_entry = entries
            .iter()
            .find(|entry| entry.path == selection.entry_path);

        if let Some(entry) = previous_entry {
            match select_field(entry) {
                FieldAction::EntrySelected(attribute_selection) => {
                    return Ok(Some(EntrySelection {
                        entry_path: entry.path.clone(),
                        selected_at: attribute_selection.selected_at,
                    }));
                }
                FieldAction::Back => {
                    // Do nothing, the loop below will show the picker
                }
            }
        }
    }

    loop {
        // If there is a previously selected item, move it to the front of the list
        if let Some(selection) = previous_selection {
            let previous_selection_index =
                entries.iter().position(|s| s.path == selection.entry_path);

            // Move the matching item to the front
            if let Some(index) = previous_selection_index {
                entries.swap(0, index)
            }
        }

        let Some(selected_entry) = ui::fuzzel_select("Entry: ", &entries) else {
            return Ok(None);
        };

        match select_field(selected_entry) {
            FieldAction::EntrySelected(attribute_selection) => {
                return Ok(Some(EntrySelection {
                    entry_path: selected_entry.path.clone(),
                    selected_at: attribute_selection.selected_at,
                }));
            }
            FieldAction::Back => {
                continue;
            }
        }
    }
}

fn select_field(entry: &Entry) -> FieldAction {
    let totp_field = if entry.totp_settings.is_some() {
        Some(Attribute {
            kind: FieldKind::Totp,
            protected: false,
            value: entry
                .totp_code()
                .unwrap_or("Failed to generate token".to_string()),
        })
    } else {
        None
    };

    let fields: Vec<&Attribute> = entry
        .display_fields()
        .into_iter()
        .filter(|field| !field.value.is_empty())
        .chain(totp_field.iter())
        .collect();

    let Some(action) = ui::fuzzel_select(&entry.path, &fields) else {
        // Nothing selected
        return FieldAction::Back;
    };

    let fresh_value = if action.kind == FieldKind::Totp {
        entry.totp_code().unwrap_or_default()
    } else {
        action.value.clone()
    };

    if !ui::type_text(&fresh_value) {
        ui::notify(
            "Could not type into the active window",
            Duration::from_secs(3),
        );
    }

    FieldAction::EntrySelected(FieldSelection {
        selected_at: Instant::now(),
    })
}
