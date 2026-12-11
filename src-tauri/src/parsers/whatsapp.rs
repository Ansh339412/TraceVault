use crate::error::{TraceVaultError, VaultResult};
use crate::parsers::{
    infer_media_type, ParseWarning, ParsedAttachmentRef, ParsedConversation, ParsedExport,
    ParsedMessage, ParsedParticipant,
};
use chrono::NaiveDateTime;
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Parse a WhatsApp export from either a single `.txt` file or an extracted directory containing `.txt` + media.
/// `archive_name_hint` provides a stable conversation title fallback when `_chat.txt` is extracted from a ZIP archive.
pub fn parse_whatsapp_export(root_path: &Path, archive_name_hint: Option<&str>) -> VaultResult<ParsedExport> {
    let mut txt_files = Vec::new();
    let mut media_index: HashMap<String, PathBuf> = HashMap::new();

    if root_path.is_file() {
        txt_files.push(root_path.to_path_buf());
        if let Some(parent) = root_path.parent() {
            index_media_files(parent, &mut media_index, 1);
        }
    } else if root_path.is_dir() {
        for entry in WalkDir::new(root_path).into_iter().flatten() {
            if entry.file_type().is_file() {
                let p = entry.path();
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_lowercase();
                if ext == "txt" {
                    txt_files.push(p.to_path_buf());
                } else if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                    media_index.insert(fname.to_lowercase(), p.to_path_buf());
                }
            }
        }
    } else {
        return Err(TraceVaultError::Parser(
            "WhatsApp export path does not exist".into(),
        ));
    }

    if txt_files.is_empty() {
        return Err(TraceVaultError::Parser(
            "No WhatsApp .txt conversation files found in export".into(),
        ));
    }

    let mut conversations = Vec::new();
    let mut warnings = Vec::new();

    for txt_path in txt_files {
        let raw_bytes = fs::read(&txt_path)?;
        let text = String::from_utf8_lossy(&raw_bytes).into_owned();
        let title = derive_whatsapp_title(&txt_path, archive_name_hint);
        let (conv, mut conv_warnings) = parse_whatsapp_txt(&text, &title, &media_index)?;
        warnings.append(&mut conv_warnings);
        if !conv.messages.is_empty() {
            conversations.push(conv);
        }
    }

    Ok(ParsedExport {
        platform: "whatsapp".into(),
        conversations,
        standalone_contacts: Vec::new(),
        warnings,
    })
}

fn index_media_files(dir: &Path, map: &mut HashMap<String, PathBuf>, max_depth: usize) {
    for entry in WalkDir::new(dir).max_depth(max_depth).into_iter().flatten() {
        if entry.file_type().is_file() {
            if let Some(fname) = entry.path().file_name().and_then(|s| s.to_str()) {
                if !fname.to_lowercase().ends_with(".txt") {
                    map.insert(fname.to_lowercase(), entry.path().to_path_buf());
                }
            }
        }
    }
}

fn derive_whatsapp_title(txt_path: &Path, archive_name_hint: Option<&str>) -> String {
    let stem = txt_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("WhatsApp Conversation");
    let cleaned = stem
        .strip_prefix("WhatsApp Chat with ")
        .or_else(|| stem.strip_prefix("WhatsApp Chat - "))
        .unwrap_or(stem);
    if cleaned == "_chat" {
        if let Some(hint) = archive_name_hint {
            let h = Path::new(hint)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(hint);
            return h
                .strip_prefix("WhatsApp Chat with ")
                .or_else(|| h.strip_prefix("WhatsApp Chat - "))
                .unwrap_or(h)
                .to_string();
        }
        txt_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("WhatsApp Conversation")
            .to_string()
    } else {
        cleaned.to_string()
    }
}

/// Core WhatsApp text parser handling Android & iOS formats, multi-line messages,
/// international locales, Unicode/emoji, system messages, and media placeholders.
pub fn parse_whatsapp_txt(
    content: &str,
    default_title: &str,
    media_index: &HashMap<String, PathBuf>,
) -> VaultResult<(ParsedConversation, Vec<ParseWarning>)> {
    // Strip UTF-8 BOM if present
    let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);

    // Matches:
    // 1. iOS bracketed: [12/05/2024, 14:30:05] Alice: Hello
    //    or [5/12/24, 2:30:05 PM] Alice: Hello
    // 2. Android dashed: 12/05/2024, 14:30 - Alice: Hello
    //    or 5/12/24, 2:30 PM - Alice: Hello
    //    or 2024-05-12, 14:30:05 - Alice: Hello
    let ios_re = Regex::new(
        r"^[\u{200E}\u{200F}\u{202A}-\u{202E}]*\[(\d{1,4}[./-]\d{1,2}[./-]\d{1,4},?\s+\d{1,2}:\d{2}(?::\d{2})?(?:[\s\u{202F}]+[AaPp][Mm])?)\]\s+(.*)$",
    )
    .expect("valid ios regex");

    let android_re = Regex::new(
        r"^[\u{200E}\u{200F}\u{202A}-\u{202E}]*(\d{1,4}[./-]\d{1,2}[./-]\d{1,4},?\s+\d{1,2}:\d{2}(?::\d{2})?(?:[\s\u{202F}]+[AaPp][Mm])?)\s+[-–]\s+(.*)$",
    )
    .expect("valid android regex");

    let attached_angle_re = Regex::new(r"(?i)<attached:\s*([^>]+)>").expect("valid attached re");
    let attached_paren_re =
        Regex::new(r"(?i)^([^\r\n]+?\.[a-z0-9]{2,5})\s+\(file attached\)").expect("valid paren re");
    let omitted_re = Regex::new(
        r"(?i)^(?:<Media omitted>|image omitted|video omitted|audio omitted|sticker omitted|document omitted|GIF omitted|Contact card omitted)$",
    )
    .expect("valid omitted re");

    let mut raw_entries: Vec<(String, String, usize)> = Vec::new();
    let mut warnings = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        let cleaned_start = line.trim_start_matches(['\u{200E}', '\u{200F}', '\u{FEFF}']);

        if let Some(caps) = ios_re.captures(cleaned_start) {
            let ts = caps[1].to_string();
            let rest = caps[2].to_string();
            raw_entries.push((ts, rest, idx + 1));
        } else if let Some(caps) = android_re.captures(cleaned_start) {
            let ts = caps[1].to_string();
            let rest = caps[2].to_string();
            raw_entries.push((ts, rest, idx + 1));
        } else if let Some(last) = raw_entries.last_mut() {
            // Multi-line continuation of the previous message
            last.1.push('\n');
            last.1.push_str(line);
        } else if !cleaned_start.trim().is_empty() {
            warnings.push(ParseWarning {
                location: Some(format!("line {}", idx + 1)),
                message: "Unmatched leading line preserved in warning log".into(),
            });
        }
    }

    let mut messages = Vec::with_capacity(raw_entries.len());
    let mut participants_map: BTreeMap<String, ParsedParticipant> = BTreeMap::new();

    for (ts_raw, body_raw, line_no) in raw_entries {
        let normalized_ts = normalize_whatsapp_timestamp(&ts_raw);
        if normalized_ts.is_none() {
            warnings.push(ParseWarning {
                location: Some(format!("line {}", line_no)),
                message: format!("Could not normalize timestamp '{}' — original text preserved", ts_raw),
            });
        }

        // Split "Sender: Message" on first ": " (if absent, it is a system message — never invent sender!)
        let (sender_opt, msg_body) = split_sender_and_body(&body_raw);

        if let Some(ref sender) = sender_opt {
            participants_map
                .entry(sender.clone())
                .and_modify(|p| {
                    if let Some(ref nts) = normalized_ts {
                        p.observed_at = Some(nts.clone());
                    }
                })
                .or_insert_with(|| ParsedParticipant {
                    display_name: sender.clone(),
                    username: None,
                    phone_number: extract_phone_if_looks_like_number(sender),
                    platform_user_id: None,
                    observed_at: normalized_ts.clone(),
                });
        }

        let trimmed_body = msg_body.trim_matches(['\u{200E}', '\u{200F}', ' ']);
        let mut attachments = Vec::new();
        let mut message_type = if sender_opt.is_none() {
            "system".to_string()
        } else {
            "text".to_string()
        };

        // Detect attached files
        if let Some(caps) = attached_angle_re.captures(trimmed_body) {
            let fname = caps[1].trim().to_string();
            attachments.push(build_attachment_ref(&fname, media_index));
            message_type = "media".to_string();
        } else if let Some(caps) = attached_paren_re.captures(trimmed_body) {
            let fname = caps[1].trim().to_string();
            attachments.push(build_attachment_ref(&fname, media_index));
            message_type = "media".to_string();
        } else if omitted_re.is_match(trimmed_body) {
            attachments.push(ParsedAttachmentRef {
                original_filename: trimmed_body.to_string(),
                relative_source_path: None,
                media_type: infer_omitted_type(trimmed_body),
                mime_type: None,
                is_missing: true,
                missing_reason: Some(
                    "Media omitted by WhatsApp during export (original file not present in archive)"
                        .into(),
                ),
            });
            message_type = "media".to_string();
        }

        messages.push(ParsedMessage {
            original_message_id: None,
            sender_display_name: sender_opt,
            original_timestamp_text: ts_raw,
            normalized_timestamp: normalized_ts,
            timezone_info: Some("Export local time (timezone not embedded by WhatsApp)".into()),
            message_type,
            text_content: Some(msg_body),
            provenance_note: Some(format!("WhatsApp TXT line {}", line_no)),
            attachments,
            shared_contents: Vec::new(),
        });
    }

    let participants: Vec<ParsedParticipant> = participants_map.into_values().collect();
    let is_group = participants.len() > 2;

    Ok((
        ParsedConversation {
            external_thread_id: Some(format!("wa:{}", default_title)),
            title: default_title.to_string(),
            is_group,
            participants,
            messages,
        },
        warnings,
    ))
}

fn split_sender_and_body(raw: &str) -> (Option<String>, String) {
    // Only consider sender prefix on the first line
    let first_line_end = raw.find('\n').unwrap_or(raw.len());
    let first_line = &raw[..first_line_end];

    if let Some(colon_idx) = first_line.find(": ") {
        let candidate = first_line[..colon_idx].trim_matches(['\u{200E}', '\u{200F}', ' ']);
        // Guard against system messages containing colons like "Messages and calls are end-to-end encrypted..."
        if !candidate.is_empty() && candidate.len() <= 100 && !candidate.contains("http://") && !candidate.contains("https://") {
            let body = raw[colon_idx + 2..].to_string();
            return (Some(candidate.to_string()), body);
        }
    }
    (None, raw.to_string())
}

fn build_attachment_ref(
    filename: &str,
    media_index: &HashMap<String, PathBuf>,
) -> ParsedAttachmentRef {
    let (media_type, mime_type) = infer_media_type(filename);
    if let Some(found_path) = media_index.get(&filename.to_lowercase()) {
        ParsedAttachmentRef {
            original_filename: filename.to_string(),
            relative_source_path: Some(found_path.clone()),
            media_type,
            mime_type,
            is_missing: false,
            missing_reason: None,
        }
    } else {
        ParsedAttachmentRef {
            original_filename: filename.to_string(),
            relative_source_path: None,
            media_type,
            mime_type,
            is_missing: true,
            missing_reason: Some(format!(
                "Referenced attachment '{}' not found in the exported archive",
                filename
            )),
        }
    }
}

fn infer_omitted_type(placeholder: &str) -> String {
    let low = placeholder.to_lowercase();
    if low.contains("image") || low.contains("sticker") || low.contains("gif") {
        "image".into()
    } else if low.contains("video") {
        "video".into()
    } else if low.contains("audio") {
        "audio".into()
    } else if low.contains("document") {
        "document".into()
    } else {
        "other".into()
    }
}

fn extract_phone_if_looks_like_number(sender: &str) -> Option<String> {
    let digits: String = sender.chars().filter(|c| c.is_ascii_digit()).collect();
    if sender.starts_with('+') && digits.len() >= 8 && digits.len() <= 15 {
        Some(sender.to_string())
    } else {
        None
    }
}

/// Normalize WhatsApp timestamp across common international formats into ISO-8601 (`YYYY-MM-DDTHH:MM:SS`).
/// Original timestamp text is ALWAYS preserved separately.
pub fn normalize_whatsapp_timestamp(raw: &str) -> Option<String> {
    // Normalize narrow no-break space and multiple spaces
    let cleaned = raw
        .replace('\u{202F}', " ")
        .replace('\u{00A0}', " ")
        .replace(',', " ");
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");

    let formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%d/%m/%Y %I:%M:%S %p",
        "%d/%m/%Y %I:%M %p",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
        "%m/%d/%Y %I:%M:%S %p",
        "%m/%d/%Y %I:%M %p",
        "%d/%m/%y %H:%M:%S",
        "%d/%m/%y %H:%M",
        "%d/%m/%y %I:%M:%S %p",
        "%d/%m/%y %I:%M %p",
        "%m/%d/%y %I:%M:%S %p",
        "%m/%d/%y %I:%M %p",
        "%m/%d/%y %H:%M:%S",
        "%m/%d/%y %H:%M",
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y %H:%M",
        "%d.%m.%y %H:%M:%S",
        "%d.%m.%y %H:%M",
        "%d-%m-%Y %H:%M:%S",
        "%d-%m-%Y %H:%M",
    ];

    for fmt in &formats {
        if let Ok(dt) = NaiveDateTime::parse_from_str(&collapsed, fmt) {
            return Some(dt.format("%Y-%m-%dT%H:%M:%S").to_string());
        }
    }
    None
}
