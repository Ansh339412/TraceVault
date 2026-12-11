use crate::crypto::{cipher, ActiveVaultKeys, VaultKeyHeader};
use crate::db::queries;
use crate::error::{TraceVaultError, VaultResult};
use crate::integrity::{self, audit};
use crate::models::EvidenceReportResult;
use crate::storage::VaultPaths;
use printpdf::{BuiltinFont, Mm, PdfDocument};
use rusqlite::{params, Connection};
use serde_json::json;
use std::fs::File;
use std::io::BufWriter;
use std::path::PathBuf;

/// Generate a formal PDF Evidence Report for a selected conversation.
/// Includes:
/// - Platform, participants, contact identifiers, date range
/// - Chronological messages with original & normalized timestamps, sender, text, attachments, shared URLs
/// - Original source export SHA-256 fingerprints & integrity verification status
/// - Explicit provenance & limitations statement (never claims PDF is an independently authenticated platform record)
pub fn generate_conversation_pdf_report(
    conn: &Connection,
    paths: &VaultPaths,
    header: &VaultKeyHeader,
    keys: &ActiveVaultKeys,
    conversation_id: &str,
    output_path: Option<PathBuf>,
) -> VaultResult<EvidenceReportResult> {
    let (platform, title, first_at, last_at, source_file_id): (
        String,
        String,
        Option<String>,
        Option<String>,
        String,
    ) = conn
        .query_row(
            "SELECT platform, title, first_message_at, last_message_at, source_file_id
             FROM conversations WHERE id = ?1",
            params![conversation_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .map_err(|_| TraceVaultError::NotFound("Conversation not found".into()))?;

    let (src_fname, src_sha256, src_imported_at): (String, String, String) = conn.query_row(
        "SELECT original_filename, sha256, imported_at FROM source_files WHERE id = ?1",
        params![source_file_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;

    let participants: Vec<(String, Option<String>, Option<String>)> = {
        let mut stmt = conn.prepare(
            "SELECT c.display_name, c.username, c.phone_number
             FROM conversation_participants cp
             JOIN contacts c ON c.id = cp.contact_id
             WHERE cp.conversation_id = ?1",
        )?;
        let rows = stmt
            .query_map(params![conversation_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let messages = queries::get_conversation_messages(conn, conversation_id, 50_000, 0)?;
    let integrity_rep = integrity::verify_vault_integrity(conn, paths, header, keys)?;

    let report_id = format!("rep-{}", uuid::Uuid::new_v4());
    let generated_at = chrono::Utc::now().to_rfc3339();

    let out_path = output_path.unwrap_or_else(|| {
        paths
            .reports_dir()
            .join(format!("TraceVault_Report_{}.pdf", report_id))
    });
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let (doc, page1, layer1) = PdfDocument::new(
        &format!("TraceVault Evidence Report - {}", title),
        Mm(210.0),
        Mm(297.0),
        "Layer 1",
    );

    let font_regular = doc
        .add_builtin_font(BuiltinFont::Helvetica)
        .map_err(|e| TraceVaultError::Report(e.to_string()))?;
    let font_bold = doc
        .add_builtin_font(BuiltinFont::HelveticaBold)
        .map_err(|e| TraceVaultError::Report(e.to_string()))?;
    let font_mono = doc
        .add_builtin_font(BuiltinFont::Courier)
        .map_err(|e| TraceVaultError::Report(e.to_string()))?;

    let mut cur_page = page1;
    let mut cur_layer = layer1;
    let mut y_mm: f32 = 280.0;

    let write_line = |doc: &printpdf::PdfDocumentReference,
                      cur_page: &mut printpdf::PdfPageIndex,
                      cur_layer: &mut printpdf::PdfLayerIndex,
                      y: &mut f32,
                      text: &str,
                      size: f32,
                      font: &printpdf::IndirectFontRef| {
        if *y < 20.0 {
            let (np, nl) = doc.add_page(Mm(210.0), Mm(297.0), "Layer 1");
            *cur_page = np;
            *cur_layer = nl;
            *y = 280.0;
        }
        let layer = doc.get_page(*cur_page).get_layer(*cur_layer);
        // Strip non-WinAnsi control characters for Helvetica builtin font compatibility
        let safe_text: String = text
            .chars()
            .map(|c| if c.is_ascii() && !c.is_control() { c } else if c == '\t' { ' ' } else { '?' })
            .collect();
        layer.use_text(safe_text, size, Mm(15.0), Mm(*y), font);
        *y -= (size * 0.45).max(4.5);
    };

    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, "TRACEVAULT DIGITAL EVIDENCE ARCHIVE REPORT", 14.0, &font_bold);
    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &format!("Report ID: {}  |  Generated (UTC): {}", report_id, generated_at), 8.5, &font_mono);
    y_mm -= 3.0;

    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, "1. CONVERSATION & PROVENANCE METADATA", 11.0, &font_bold);
    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &format!("Platform: {}   |   Conversation: {}", platform.to_uppercase(), title), 9.5, &font_regular);
    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &format!("Date Range: {} to {}", first_at.as_deref().unwrap_or("Unknown"), last_at.as_deref().unwrap_or("Unknown")), 9.5, &font_regular);
    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &format!("Source Export File: {} (Imported: {})", src_fname, src_imported_at), 9.0, &font_regular);
    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &format!("Original Source SHA-256: {}", src_sha256), 8.0, &font_mono);
    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &format!("Vault Integrity Status: {} (Manifest Sig: {}, Audit Chain: {})", integrity_rep.overall_status.to_uppercase(), integrity_rep.manifest_signature_valid, integrity_rep.audit_chain_valid), 9.0, &font_regular);
    y_mm -= 2.0;

    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, "Participants:", 9.5, &font_bold);
    for (name, user, phone) in &participants {
        let mut line = format!("  - {}", name);
        if let Some(u) = user {
            line.push_str(&format!(" (@{})", u));
        }
        if let Some(p) = phone {
            line.push_str(&format!(" [{}]", p));
        }
        write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &line, 8.5, &font_regular);
    }
    y_mm -= 3.0;

    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, "2. PROVENANCE & LIMITATIONS STATEMENT", 11.0, &font_bold);
    for chunk in wrap_text(
        "IMPORTANT: This PDF report was generated locally from user-provided platform export files archived in TraceVault. Cryptographic hashes verify consistency with the archived copy stored in TraceVault only. This document is NOT an independently authenticated platform record from WhatsApp or Instagram. Original exported files are preserved separately in encrypted byte-for-byte storage.",
        95,
    ) {
        write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &chunk, 8.5, &font_regular);
    }
    y_mm -= 4.0;

    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &format!("3. CHRONOLOGICAL MESSAGE RECORD ({} Messages)", messages.len()), 11.0, &font_bold);
    y_mm -= 2.0;

    let mut total_attachments = 0i64;
    for msg in &messages {
        let sender = msg.sender_display_name.as_deref().unwrap_or("[System]");
        let header_line = format!(
            "[Orig: {} | Norm: {}] {} ({})",
            msg.original_timestamp_text,
            msg.normalized_timestamp.as_deref().unwrap_or("Unparsed"),
            sender,
            msg.message_type
        );
        write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &header_line, 8.5, &font_bold);

        if let Some(ref txt) = msg.text_content {
            for line in txt.lines() {
                for wrapped in wrap_text(line, 96) {
                    write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &format!("  {}", wrapped), 8.5, &font_regular);
                }
            }
        }

        for att in &msg.attachments {
            total_attachments += 1;
            let att_line = if att.is_missing {
                format!("  [MISSING ATTACHMENT] {} - {}", att.original_filename, att.missing_reason.as_deref().unwrap_or("Unavailable"))
            } else {
                format!("  [ATTACHMENT] {} ({} bytes) SHA-256: {}", att.original_filename, att.size_bytes, att.sha256.as_deref().unwrap_or("N/A"))
            };
            for wrapped in wrap_text(&att_line, 92) {
                write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &wrapped, 7.5, &font_mono);
            }
        }

        for sh in &msg.shared_contents {
            let sh_line = format!("  [SHARED {} URL ONLY] {} ({})", sh.content_type.to_uppercase(), sh.source_url, sh.owner_handle.as_deref().unwrap_or("Unknown owner"));
            for wrapped in wrap_text(&sh_line, 92) {
                write_line(&doc, &mut cur_page, &mut cur_layer, &mut y_mm, &wrapped, 7.5, &font_mono);
            }
        }

        y_mm -= 1.5;
    }

    let file = File::create(&out_path)?;
    doc.save(&mut BufWriter::new(file))
        .map_err(|e| TraceVaultError::Report(format!("Failed to write PDF: {}", e)))?;

    let (report_sha256, _) = cipher::sha256_file(&out_path)?;

    audit::record_audit_event(
        conn,
        keys,
        "EVIDENCE_REPORT_GENERATED",
        Some(&report_id),
        json!({
            "conversation_id": conversation_id,
            "report_sha256": report_sha256,
            "message_count": messages.len(),
            "attachment_count": total_attachments,
            "integrity_status": integrity_rep.overall_status
        }),
    )?;

    Ok(EvidenceReportResult {
        report_id,
        output_path: out_path.display().to_string(),
        report_sha256,
        message_count: messages.len() as i64,
        attachment_count: total_attachments,
        generated_at,
        integrity_status: integrity_rep.overall_status,
    })
}

fn wrap_text(text: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.len() + word.len() + 1 > max_chars && !current.is_empty() {
            lines.push(current);
            current = word.to_string();
        } else {
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(word);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}
