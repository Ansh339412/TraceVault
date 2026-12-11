pub mod instagram;
pub mod whatsapp;

use crate::error::VaultResult;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ParsedExport {
    pub platform: String,
    pub conversations: Vec<ParsedConversation>,
    pub standalone_contacts: Vec<ParsedParticipant>,
    pub warnings: Vec<ParseWarning>,
}

#[derive(Debug, Clone)]
pub struct ParsedConversation {
    pub external_thread_id: Option<String>,
    pub title: String,
    pub is_group: bool,
    pub participants: Vec<ParsedParticipant>,
    pub messages: Vec<ParsedMessage>,
}

#[derive(Debug, Clone)]
pub struct ParsedParticipant {
    pub display_name: String,
    pub username: Option<String>,
    pub phone_number: Option<String>,
    pub platform_user_id: Option<String>,
    pub observed_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedMessage {
    pub original_message_id: Option<String>,
    pub sender_display_name: Option<String>,
    pub original_timestamp_text: String,
    pub normalized_timestamp: Option<String>,
    pub timezone_info: Option<String>,
    pub message_type: String, // text | media | system | shared_content | call | unknown
    pub text_content: Option<String>,
    pub provenance_note: Option<String>,
    pub attachments: Vec<ParsedAttachmentRef>,
    pub shared_contents: Vec<ParsedSharedContent>,
}

#[derive(Debug, Clone)]
pub struct ParsedAttachmentRef {
    pub original_filename: String,
    pub relative_source_path: Option<PathBuf>,
    pub media_type: String,
    pub mime_type: Option<String>,
    pub is_missing: bool,
    pub missing_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedSharedContent {
    pub content_type: String, // reel | post | link | story | other
    pub source_url: String,
    pub title: Option<String>,
    pub owner_handle: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct ParseWarning {
    pub location: Option<String>,
    pub message: String,
}

/// Detect whether an extracted directory or single file belongs to WhatsApp or Instagram.
pub fn detect_platform_from_path(path: &Path) -> VaultResult<Option<String>> {
    if path.is_file() {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();
        if ext == "txt" {
            return Ok(Some("whatsapp".into()));
        }
        if ext == "json" || ext == "html" || ext == "htm" {
            return Ok(Some("instagram".into()));
        }
        if ext == "zip" {
            let entries = crate::storage::archive::list_zip_entries(path)?;
            for e in &entries {
                let low = e.to_lowercase();
                if low.contains("messages/inbox/") || low.ends_with("message_1.json") || low.ends_with("message_1.html") {
                    return Ok(Some("instagram".into()));
                }
            }
            for e in &entries {
                let low = e.to_lowercase();
                if low.ends_with("_chat.txt") || low.contains("whatsapp chat with") || low.ends_with(".txt") {
                    return Ok(Some("whatsapp".into()));
                }
            }
        }
        return Ok(None);
    }

    // Directory inspection
    for entry in walkdir::WalkDir::new(path).max_depth(4).into_iter().flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        let full = entry.path().to_string_lossy().to_lowercase();
        if full.contains("messages") && (name == "message_1.json" || name == "message_1.html") {
            return Ok(Some("instagram".into()));
        }
        if name == "_chat.txt" || name.starts_with("whatsapp chat with") {
            return Ok(Some("whatsapp".into()));
        }
    }
    Ok(None)
}

pub fn infer_media_type(filename: &str) -> (String, Option<String>) {
    let ext = Path::new(filename)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" => ("image".into(), Some("image/jpeg".into())),
        "png" => ("image".into(), Some("image/png".into())),
        "gif" => ("image".into(), Some("image/gif".into())),
        "webp" => ("image".into(), Some("image/webp".into())),
        "heic" | "heif" => ("image".into(), Some("image/heic".into())),
        "mp4" | "mov" | "mkv" | "webm" | "3gp" => ("video".into(), Some(format!("video/{}", ext))),
        "opus" | "ogg" => ("voice_note".into(), Some("audio/ogg".into())),
        "mp3" | "m4a" | "wav" | "aac" => ("audio".into(), Some(format!("audio/{}", ext))),
        "pdf" => ("document".into(), Some("application/pdf".into())),
        "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "csv" => {
            ("document".into(), Some("application/octet-stream".into()))
        }
        _ => ("other".into(), None),
    }
}
