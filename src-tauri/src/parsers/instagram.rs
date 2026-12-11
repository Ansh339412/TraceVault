use crate::error::{TraceVaultError, VaultResult};
use crate::parsers::{
    infer_media_type, ParseWarning, ParsedAttachmentRef, ParsedConversation, ParsedExport,
    ParsedMessage, ParsedParticipant, ParsedSharedContent,
};
use chrono::{TimeZone, Utc};
use scraper::{Html, Selector};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Fix Meta/Instagram's JSON export encoding quirk where UTF-8 bytes are escaped as Latin-1 code points.
/// If re-interpreting the chars (<= 0xFF) as UTF-8 succeeds, returns the true UTF-8 string (e.g. emoji & non-ASCII);
/// otherwise returns the original string unchanged.
pub fn fix_meta_encoding(input: &str) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    let mut bytes = Vec::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if code <= 0xFF {
            bytes.push(code as u8);
        } else {
            // Already contains true Unicode (> U+00FF), leave untouched
            return input.to_string();
        }
    }
    match String::from_utf8(bytes) {
        Ok(decoded) => decoded,
        Err(_) => input.to_string(),
    }
}

/// Parse an official Instagram Data Download export (directory, single JSON, or single HTML file).
pub fn parse_instagram_export(root_path: &Path) -> VaultResult<ParsedExport> {
    let mut json_msg_files: Vec<PathBuf> = Vec::new();
    let mut html_msg_files: Vec<PathBuf> = Vec::new();
    let mut follower_files: Vec<PathBuf> = Vec::new();
    let mut warnings = Vec::new();

    let export_root = if root_path.is_file() {
        let ext = root_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        if ext == "json" {
            json_msg_files.push(root_path.to_path_buf());
        } else if ext == "html" || ext == "htm" {
            html_msg_files.push(root_path.to_path_buf());
        }
        root_path.parent().unwrap_or(root_path).to_path_buf()
    } else if root_path.is_dir() {
        for entry in WalkDir::new(root_path).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_lowercase();
            let full_low = p.to_string_lossy().to_lowercase();

            if fname.starts_with("message_") && fname.ends_with(".json") {
                json_msg_files.push(p.to_path_buf());
            } else if fname.starts_with("message_") && (fname.ends_with(".html") || fname.ends_with(".htm")) {
                html_msg_files.push(p.to_path_buf());
            } else if (full_low.contains("followers") || full_low.contains("following"))
                && fname.ends_with(".json")
            {
                follower_files.push(p.to_path_buf());
            }
        }
        root_path.to_path_buf()
    } else {
        return Err(TraceVaultError::Parser(
            "Instagram export path does not exist".into(),
        ));
    };

    if json_msg_files.is_empty() && html_msg_files.is_empty() && follower_files.is_empty() {
        return Err(TraceVaultError::Parser(
            "No supported Instagram message JSON/HTML or follower files found".into(),
        ));
    }

    // Group multi-part thread JSONs (message_1.json, message_2.json) by parent thread directory
    let mut thread_groups: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for f in json_msg_files {
        let parent = f.parent().unwrap_or(&export_root).to_path_buf();
        thread_groups.entry(parent).or_default().push(f);
    }

    let mut conversations = Vec::new();
    for (thread_dir, mut files) in thread_groups {
        files.sort();
        match parse_instagram_json_thread(&export_root, &thread_dir, &files, &mut warnings) {
            Ok(Some(conv)) => conversations.push(conv),
            Ok(None) => {}
            Err(e) => warnings.push(ParseWarning {
                location: Some(thread_dir.display().to_string()),
                message: format!("Failed to parse Instagram JSON thread: {}", e),
            }),
        }
    }

    for html_file in html_msg_files {
        match parse_instagram_html_file(&html_file, &mut warnings) {
            Ok(Some(conv)) => conversations.push(conv),
            Ok(None) => {}
            Err(e) => warnings.push(ParseWarning {
                location: Some(html_file.display().to_string()),
                message: format!("Failed to parse Instagram HTML file: {}", e),
            }),
        }
    }

    // Parse available follower/following contact lists
    let mut standalone_contacts = Vec::new();
    for ff in follower_files {
        if let Ok(mut contacts) = parse_instagram_followers_json(&ff) {
            standalone_contacts.append(&mut contacts);
        }
    }

    Ok(ParsedExport {
        platform: "instagram".into(),
        conversations,
        standalone_contacts,
        warnings,
    })
}

fn parse_instagram_json_thread(
    export_root: &Path,
    thread_dir: &Path,
    files: &[PathBuf],
    warnings: &mut Vec<ParseWarning>,
) -> VaultResult<Option<ParsedConversation>> {
    let mut title = String::new();
    let mut thread_path: Option<String> = None;
    let mut participants_map: HashMap<String, ParsedParticipant> = HashMap::new();
    let mut messages: Vec<ParsedMessage> = Vec::new();

    for file_path in files {
        let raw = fs::read_to_string(file_path)?;
        let val: Value = serde_json::from_str(&raw)?;

        if title.is_empty() {
            if let Some(t) = val.get("title").and_then(|v| v.as_str()) {
                title = fix_meta_encoding(t);
            }
        }
        if thread_path.is_none() {
            thread_path = val
                .get("thread_path")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
        }

        if let Some(parts) = val.get("participants").and_then(|v| v.as_array()) {
            for p in parts {
                if let Some(name) = p.get("name").and_then(|v| v.as_str()) {
                    let fixed = fix_meta_encoding(name);
                    participants_map
                        .entry(fixed.clone())
                        .or_insert_with(|| ParsedParticipant {
                            display_name: fixed,
                            username: None,
                            phone_number: None,
                            platform_user_id: None,
                            observed_at: None,
                        });
                }
            }
        }

        if let Some(msgs) = val.get("messages").and_then(|v| v.as_array()) {
            for (idx, m) in msgs.iter().enumerate() {
                let sender = m
                    .get("sender_name")
                    .and_then(|v| v.as_str())
                    .map(fix_meta_encoding);

                let ts_ms = m.get("timestamp_ms").and_then(|v| v.as_i64());
                let (orig_ts, norm_ts) = match ts_ms {
                    Some(ms) => {
                        let iso = Utc
                            .timestamp_millis_opt(ms)
                            .single()
                            .map(|dt| dt.to_rfc3339());
                        (ms.to_string(), iso)
                    }
                    None => {
                        warnings.push(ParseWarning {
                            location: Some(format!("{}[{}]", file_path.display(), idx)),
                            message: "Instagram message missing timestamp_ms".into(),
                        });
                        ("UNKNOWN_TIMESTAMP".into(), None)
                    }
                };

                if let Some(ref sname) = sender {
                    participants_map
                        .entry(sname.clone())
                        .and_modify(|p| {
                            if let Some(ref nts) = norm_ts {
                                p.observed_at = Some(nts.clone());
                            }
                        })
                        .or_insert_with(|| ParsedParticipant {
                            display_name: sname.clone(),
                            username: None,
                            phone_number: None,
                            platform_user_id: None,
                            observed_at: norm_ts.clone(),
                        });
                }

                let text_content = m
                    .get("content")
                    .and_then(|v| v.as_str())
                    .map(fix_meta_encoding);

                let mut attachments = Vec::new();
                collect_ig_media_array(m, "photos", "image", export_root, thread_dir, &mut attachments);
                collect_ig_media_array(m, "videos", "video", export_root, thread_dir, &mut attachments);
                collect_ig_media_array(m, "audio_files", "voice_note", export_root, thread_dir, &mut attachments);
                collect_ig_media_array(m, "files", "document", export_root, thread_dir, &mut attachments);

                let mut shared_contents = Vec::new();
                if let Some(share) = m.get("share") {
                    if let Some(link) = share.get("link").and_then(|v| v.as_str()) {
                        let content_type = if link.contains("/reel/") || link.contains("/reels/") {
                            "reel"
                        } else if link.contains("/p/") {
                            "post"
                        } else if link.contains("/stories/") {
                            "story"
                        } else {
                            "link"
                        };
                        let owner = share
                            .get("original_content_owner")
                            .and_then(|v| v.as_str())
                            .map(fix_meta_encoding);
                        let share_text = share
                            .get("share_text")
                            .and_then(|v| v.as_str())
                            .map(fix_meta_encoding);
                        shared_contents.push(ParsedSharedContent {
                            content_type: content_type.into(),
                            source_url: link.to_string(),
                            title: share_text,
                            owner_handle: owner,
                            note: "Source URL and metadata preserved from export. Original external video/post binary is not included in Instagram exports and was not downloaded.".into(),
                        });
                    }
                }

                let message_type = if !shared_contents.is_empty() {
                    "shared_content".into()
                } else if !attachments.is_empty() {
                    "media".into()
                } else if m.get("call_duration").is_some() {
                    "call".into()
                } else if sender.is_none() {
                    "system".into()
                } else {
                    "text".into()
                };

                let orig_id = m
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());

                messages.push(ParsedMessage {
                    original_message_id: orig_id,
                    sender_display_name: sender,
                    original_timestamp_text: orig_ts,
                    normalized_timestamp: norm_ts,
                    timezone_info: Some("UTC (Instagram epoch milliseconds)".into()),
                    message_type,
                    text_content,
                    provenance_note: Some(format!(
                        "Instagram JSON: {}",
                        file_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("message.json")
                    )),
                    attachments,
                    shared_contents,
                });
            }
        }
    }

    if messages.is_empty() {
        return Ok(None);
    }

    // Instagram JSON messages are stored newest-first; sort chronologically oldest-first
    messages.sort_by(|a, b| a.normalized_timestamp.cmp(&b.normalized_timestamp));

    if title.is_empty() {
        title = thread_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Instagram Thread")
            .to_string();
    }

    let participants: Vec<ParsedParticipant> = participants_map.into_values().collect();
    let is_group = participants.len() > 2;

    Ok(Some(ParsedConversation {
        external_thread_id: thread_path.or_else(|| Some(format!("ig:{}", title))),
        title,
        is_group,
        participants,
        messages,
    }))
}

fn collect_ig_media_array(
    msg_val: &Value,
    field: &str,
    default_media_type: &str,
    export_root: &Path,
    thread_dir: &Path,
    out: &mut Vec<ParsedAttachmentRef>,
) {
    if let Some(arr) = msg_val.get(field).and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(uri) = item.get("uri").and_then(|v| v.as_str()) {
                let filename = Path::new(uri)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(uri)
                    .to_string();
                let (inferred_type, mime) = infer_media_type(&filename);
                let media_type = if inferred_type == "other" {
                    default_media_type.to_string()
                } else {
                    inferred_type
                };

                // Resolve against export_root or thread_dir safely (reject traversal)
                let resolved = resolve_ig_uri(export_root, thread_dir, uri);
                if let Some(path) = resolved {
                    out.push(ParsedAttachmentRef {
                        original_filename: filename,
                        relative_source_path: Some(path),
                        media_type,
                        mime_type: mime,
                        is_missing: false,
                        missing_reason: None,
                    });
                } else {
                    out.push(ParsedAttachmentRef {
                        original_filename: filename,
                        relative_source_path: None,
                        media_type,
                        mime_type: mime,
                        is_missing: true,
                        missing_reason: Some(format!(
                            "Attachment URI '{}' referenced in Instagram JSON was not found in archive",
                            uri
                        )),
                    });
                }
            }
        }
    }
}

fn resolve_ig_uri(export_root: &Path, thread_dir: &Path, uri: &str) -> Option<PathBuf> {
    if uri.contains("..") || uri.starts_with('/') || uri.contains(':') {
        return None;
    }
    let cand1 = export_root.join(uri);
    if cand1.is_file() {
        return Some(cand1);
    }
    if let Some(fname) = Path::new(uri).file_name() {
        let cand2 = thread_dir.join(fname);
        if cand2.is_file() {
            return Some(cand2);
        }
        // Check common Instagram subfolders inside thread_dir (photos/, videos/, audio/)
        for sub in ["photos", "videos", "audio", "files"] {
            let cand3 = thread_dir.join(sub).join(fname);
            if cand3.is_file() {
                return Some(cand3);
            }
        }
    }
    None
}

fn parse_instagram_html_file(
    html_path: &Path,
    warnings: &mut Vec<ParseWarning>,
) -> VaultResult<Option<ParsedConversation>> {
    let html_str = fs::read_to_string(html_path)?;
    let doc = Html::parse_document(&html_str);

    let title_sel = Selector::parse("title, h1").ok();
    let title = title_sel
        .and_then(|s| doc.select(&s).next())
        .map(|el| el.text().collect::<String>().trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| {
            html_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("Instagram HTML Conversation")
                .to_string()
        });

    let block_sel = Selector::parse("div.pam, div._a6-g, article").map_err(|_| {
        TraceVaultError::Parser("Failed to compile Instagram HTML selector".into())
    })?;
    let sender_sel = Selector::parse("h2, div._a6-h").ok();
    let body_sel = Selector::parse("div._a6-p, p").ok();
    let time_sel = Selector::parse("div._a6-o, time").ok();

    let mut messages = Vec::new();
    let mut participants_map: HashMap<String, ParsedParticipant> = HashMap::new();

    for block in doc.select(&block_sel) {
        let sender = sender_sel
            .as_ref()
            .and_then(|s| block.select(s).next())
            .map(|el| el.text().collect::<String>().trim().to_string())
            .filter(|s| !s.is_empty());

        let text = body_sel
            .as_ref()
            .and_then(|s| block.select(s).next())
            .map(|el| el.text().collect::<String>().trim().to_string())
            .filter(|s| !s.is_empty());

        let orig_ts = time_sel
            .as_ref()
            .and_then(|s| block.select(s).next())
            .map(|el| el.text().collect::<String>().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "UNKNOWN_TIMESTAMP".into());

        if sender.is_none() && text.is_none() {
            continue;
        }

        if let Some(ref sname) = sender {
            participants_map
                .entry(sname.clone())
                .or_insert_with(|| ParsedParticipant {
                    display_name: sname.clone(),
                    username: None,
                    phone_number: None,
                    platform_user_id: None,
                    observed_at: None,
                });
        }

        messages.push(ParsedMessage {
            original_message_id: None,
            sender_display_name: sender,
            original_timestamp_text: orig_ts,
            normalized_timestamp: None,
            timezone_info: Some("Instagram HTML export timestamp".into()),
            message_type: "text".into(),
            text_content: text,
            provenance_note: Some(format!("Instagram HTML: {}", html_path.display())),
            attachments: Vec::new(),
            shared_contents: Vec::new(),
        });
    }

    if messages.is_empty() {
        warnings.push(ParseWarning {
            location: Some(html_path.display().to_string()),
            message: "No message blocks recognized in Instagram HTML file".into(),
        });
        return Ok(None);
    }

    let participants: Vec<ParsedParticipant> = participants_map.into_values().collect();
    let is_group = participants.len() > 2;

    Ok(Some(ParsedConversation {
        external_thread_id: Some(format!("ig_html:{}", title)),
        title,
        is_group,
        participants,
        messages,
    }))
}

fn parse_instagram_followers_json(path: &Path) -> VaultResult<Vec<ParsedParticipant>> {
    let raw = fs::read_to_string(path)?;
    let val: Value = serde_json::from_str(&raw)?;
    let mut out = Vec::new();

    // Instagram exports either a top-level array (followers_1.json) or { "relationships_following": [...] }
    let arr_opt = val
        .as_array()
        .or_else(|| val.get("relationships_following").and_then(|v| v.as_array()))
        .or_else(|| val.get("relationships_followers").and_then(|v| v.as_array()));

    if let Some(arr) = arr_opt {
        for item in arr {
            if let Some(slist) = item.get("string_list_data").and_then(|v| v.as_array()) {
                for entry in slist {
                    if let Some(handle) = entry.get("value").and_then(|v| v.as_str()) {
                        let ts = entry
                            .get("timestamp")
                            .and_then(|v| v.as_i64())
                            .and_then(|s| Utc.timestamp_opt(s, 0).single())
                            .map(|dt| dt.to_rfc3339());
                        let clean = fix_meta_encoding(handle);
                        out.push(ParsedParticipant {
                            display_name: clean.clone(),
                            username: Some(clean),
                            phone_number: None,
                            platform_user_id: None,
                            observed_at: ts,
                        });
                    }
                }
            }
        }
    }

    Ok(out)
}
