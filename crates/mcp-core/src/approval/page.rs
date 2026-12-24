//! The owner's page: plain text, two steps, hidden characters marked.

use sha2::{Digest, Sha256};

use super::queue::{
    PendingSend, Receiver, StoredMail, STATUS_CONFIRM, STATUS_EXPIRED, STATUS_NOTHING,
    STATUS_REJECTED, STATUS_SENDING, STATUS_SENT, STATUS_UNCERTAIN, STATUS_WAITING,
};

const REST_SCRIPT: &str = r#"(()=>{let t;const b=document.querySelectorAll("button"),rest=()=>{b.forEach(x=>x.disabled=true);clearTimeout(t);t=setTimeout(()=>b.forEach(x=>x.disabled=false),1000)};rest();b.forEach(x=>x.form.addEventListener("pointerdown",()=>{if(x.disabled)rest()}));addEventListener("focus",rest);document.addEventListener("visibilitychange",rest);addEventListener("pageshow",e=>{if(e.persisted)location.reload()})})()"#;

pub fn approval_csp() -> String {
    let sum = Sha256::digest(REST_SCRIPT.as_bytes());
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{}'; base-uri 'none'; frame-ancestors 'none'",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sum)
    )
}

pub fn render_page(item: &PendingSend) -> String {
    let (title, result, refresh) = page_state(item);
    let mut body = String::new();
    body.push_str("<h1>");
    body.push_str(&escape(title));
    body.push_str("</h1>\n");
    if !item.problem.is_empty() && item.open() {
        body.push_str("<p class=\"problem\">It cannot be sent now. ");
        body.push_str(&escape(&item.problem));
        body.push_str(" Nothing went out, the message keeps waiting.</p>\n");
    }
    if let Some(result) = result {
        body.push_str("<p>");
        body.push_str(&escape(result));
        body.push_str("</p>\n");
    }
    let mut marked = false;
    if let Some(mail) = &item.mail {
        marked |= write_mail(&mut body, mail, item);
    }
    if item.open() {
        let token = if item.status == STATUS_CONFIRM {
            &item.confirm_token
        } else {
            &item.csrf_token
        };
        if item.status == STATUS_CONFIRM {
            body.push_str(&format!(
                "<form method=\"post\" action=\"/approve/{}/reject\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>No, do not send</button></form>\n",
                escape(&item.id),
                escape(token)
            ));
            body.push_str("<p>The button to send it is further down.</p>\n");
            let who = item
                .mail
                .as_ref()
                .and_then(|m| m.to.first())
                .map(receiver_label)
                .unwrap_or_else(|| "the receivers".to_string());
            body.push_str(&format!(
                "<form class=\"far\" method=\"post\" action=\"/approve/{}/confirm\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Yes, send to {}</button></form>\n",
                escape(&item.id),
                escape(token),
                escape(&who)
            ));
        } else {
            body.push_str(&format!(
                "<form method=\"post\" action=\"/approve/{}/send\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>Send</button></form>\n",
                escape(&item.id),
                escape(token)
            ));
            body.push_str(&format!(
                "<form method=\"post\" action=\"/approve/{}/reject\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button>No, do not send</button></form>\n",
                escape(&item.id),
                escape(token)
            ));
        }
        body.push_str("<script>");
        body.push_str(REST_SCRIPT);
        body.push_str("</script>\n");
    }
    if marked {
        body.push_str("<p>Notes like [gap: ...] and [U+...] are not in the message. They stand for what a screen does not show.</p>\n");
    }

    let refresh_tag = if refresh {
        "<meta http-equiv=\"refresh\" content=\"2\">\n"
    } else {
        ""
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n{refresh_tag}<title>Mail</title>\n<style>\nbody{{font:1rem/1.5 sans-serif;max-width:40rem;margin:1rem auto;padding:0 1rem;overflow-wrap:anywhere}}\nh1{{font-size:1.5rem}}\npre{{font:inherit;white-space:pre-wrap;overflow:hidden;border:1px solid #888;padding:.75rem;margin:1rem 0}}\n.problem{{border-left:4px solid #b00;padding-left:.75rem}}\nbutton{{font:inherit;display:block;min-height:3rem;min-width:9rem;padding:.6rem 1rem;margin:0 0 2.5rem}}\nbutton:disabled{{pointer-events:none}}\n.far{{margin-top:10rem}}\n</style></head><body>\n{body}</body></html>\n"
    )
}

fn write_mail(body: &mut String, mail: &StoredMail, item: &PendingSend) -> bool {
    let mut marked = false;
    body.push_str("<p>From: ");
    marked |= write_person(body, &mail.from_name, &mail.from_address);
    body.push_str("</p>\n");
    marked |= write_list(body, "To", &mail.to);
    marked |= write_list(body, "Cc", &mail.cc);
    marked |= write_list(body, "Bcc", &mail.bcc);
    let subject = show_hidden(&mail.subject);
    marked |= subject != mail.subject;
    body.push_str("<p>Subject: <b>");
    body.push_str(&escape(&subject));
    body.push_str("</b></p>\n");
    if item.open() {
        let left = item.expires_at.saturating_sub(now_secs());
        let minutes = left.div_ceil(60).max(1);
        body.push_str(&format!("<p>valid for another {minutes} minutes</p>\n"));
    }
    let text = show_hidden(&mail.body);
    marked |= text != mail.body.replace("\r\n", "\n");
    body.push_str("<pre dir=\"auto\" translate=\"no\">");
    body.push_str(&escape(&text));
    body.push_str("</pre>\n");
    if mail.attachments.is_empty() {
        body.push_str("<p>No attachments.</p>\n");
    } else {
        body.push_str("<p>Attachments:</p><ul>\n");
        for att in &mail.attachments {
            let name = show_hidden(&att.filename);
            marked |= name != att.filename;
            body.push_str("<li>");
            body.push_str(&escape(&name));
            body.push_str(&format!(" ({} bytes)</li>\n", att.size_bytes));
        }
        body.push_str("</ul>\n");
    }
    marked
}

fn write_list(body: &mut String, label: &str, people: &[Receiver]) -> bool {
    if people.is_empty() {
        return false;
    }
    let mut marked = false;
    body.push_str("<p>");
    body.push_str(label);
    body.push_str(":</p><ul>\n");
    for person in people {
        body.push_str("<li>");
        marked |= write_person(body, &person.name, &person.address);
        body.push_str("</li>\n");
    }
    body.push_str("</ul>\n");
    marked
}

fn write_person(body: &mut String, name: &str, address: &str) -> bool {
    let shown = show_hidden(name);
    let marked = shown != name;
    if !shown.is_empty() {
        body.push_str("<b>");
        body.push_str(&escape(&shown));
        body.push_str("</b>, ");
    }
    body.push_str(&escape(address));
    marked
}

fn receiver_label(person: &Receiver) -> String {
    if person.name.is_empty() {
        person.address.clone()
    } else {
        format!("{} <{}>", show_hidden(&person.name), person.address)
    }
}

fn page_state(item: &PendingSend) -> (&'static str, Option<&'static str>, bool) {
    match item.status.as_str() {
        STATUS_WAITING => ("Send this mail?", None, false),
        STATUS_CONFIRM => ("Really send it?", None, false),
        STATUS_SENDING => (
            "It is being sent",
            Some("This page looks again by itself."),
            true,
        ),
        STATUS_SENT => ("Sent", Some("The mail went out once."), false),
        STATUS_REJECTED => ("Nothing was sent", Some("You said no."), false),
        STATUS_EXPIRED => ("Nothing was sent", Some("The 30 minutes are over."), false),
        STATUS_NOTHING => (
            "Nothing was sent",
            Some("The mail server did not take the message."),
            false,
        ),
        STATUS_UNCERTAIN => (
            "Not certain",
            Some("Look in the mailbox before you send it again."),
            false,
        ),
        _ => (
            "Not certain",
            Some("Look in the mailbox before you send it again."),
            false,
        ),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Mark long gaps and characters that a screen does not show.
pub fn show_hidden(text: &str) -> String {
    let runes: Vec<char> = text.replace("\r\n", "\n").chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < runes.len() {
        if is_blank(runes[i]) {
            let mut end = i;
            while end < runes.len() && is_blank(runes[end]) {
                end += 1;
            }
            let gap: String = runes[i..end].iter().collect();
            let lines = gap.chars().filter(|c| *c == '\n').count();
            let blanks = end - i - lines;
            if lines > 2 || blanks > 3 {
                out.push_str(&format!(
                    "[gap: {}, {}]",
                    count(lines, "line break"),
                    count(blanks, "blank")
                ));
            } else {
                for r in runes[i..end].iter().copied() {
                    if matches!(r, ' ' | '\n' | '\t' | '\u{00a0}' | '\u{202f}' | '\u{3000}') {
                        out.push(r);
                    } else {
                        out.push_str(&format!("[U+{:04X}]", r as u32));
                    }
                }
            }
            i = end;
            continue;
        }
        if is_accent(runes[i]) {
            let mut end = i;
            while end < runes.len() && is_accent(runes[end]) {
                end += 1;
            }
            if end - i > 3 {
                out.push_str(&format!("[{} accents]", end - i));
                i = end;
                continue;
            }
        }
        if is_hidden(runes[i]) && !joins_emoji(&runes, i) {
            out.push_str(&format!("[U+{:04X}]", runes[i] as u32));
        } else {
            out.push(runes[i]);
        }
        i += 1;
    }
    out
}

fn count(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

fn is_blank(r: char) -> bool {
    r.is_whitespace()
        || matches!(
            r,
            '\u{00a0}' | '\u{202f}' | '\u{3000}' | '\u{2000}'..='\u{200a}'
        )
}

fn is_accent(r: char) -> bool {
    matches!(r, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
}

fn is_hidden(r: char) -> bool {
    r.is_control()
        || matches!(
            r,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
        )
}

fn joins_emoji(runes: &[char], i: usize) -> bool {
    let at = |k: isize| -> char {
        let idx = i as isize + k;
        if idx < 0 || idx as usize >= runes.len() {
            '\0'
        } else {
            runes[idx as usize]
        }
    };
    let before = at(-1);
    match runes[i] {
        '\u{fe0f}' => {
            is_symbol(before)
                || (before.is_ascii_digit() || matches!(before, '#' | '*')) && at(1) == '\u{20e3}'
        }
        '\u{200d}' => {
            (is_symbol(before) || before == '\u{fe0f}' && is_symbol(at(-2))) && is_symbol(at(1))
        }
        _ => false,
    }
}

fn is_symbol(r: char) -> bool {
    matches!(
        r,
        '\u{2190}'..='\u{21ff}'
            | '\u{2300}'..='\u{23ff}'
            | '\u{2600}'..='\u{27bf}'
            | '\u{2b50}'
            | '\u{2b55}'
    ) || (!r.is_ascii() && !r.is_alphabetic() && !r.is_whitespace() && r as u32 > 0x2000)
}
