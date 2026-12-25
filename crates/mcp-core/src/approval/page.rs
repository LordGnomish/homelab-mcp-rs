//! What the owner sees: everything that goes out, as plain text.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, REFERRER_POLICY};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use regex::{Captures, Regex};
use sha2::{Digest, Sha256};

use super::queue::{Entry, Mail, Person, State};

/// The buttons rest for a second after the page came up. Otherwise another page can open this one under the mouse in
/// the middle of a double click. A press on a resting button starts the rest again, for a hand that does not stop. A
/// page that the browser had kept is loaded again, because it can be out of date.
const REST: &str = r#"(()=>{let t;const b=document.querySelectorAll("button"),rest=()=>{b.forEach(x=>x.disabled=true);clearTimeout(t);t=setTimeout(()=>b.forEach(x=>x.disabled=false),1000)};rest();b.forEach(x=>x.form.addEventListener("pointerdown",()=>{if(x.disabled)rest()}));addEventListener("focus",rest);document.addEventListener("visibilitychange",rest);addEventListener("pageshow",e=>{if(e.persisted)location.reload()})})()"#;

/// The last Yes has room above and below it. So it stands far from every button of the first step, on a page that fits
/// on the screen and also at the end of a long one.
const STYLE: &str = "body{font:1rem/1.5 sans-serif;max-width:40rem;margin:1rem auto;padding:0 1rem;overflow-wrap:anywhere}
h1{font-size:1.5rem}
pre,bdi{white-space:pre-wrap}
pre{font:inherit;overflow:hidden;border:1px solid #888;padding:.75rem}
.problem{border-left:4px solid #b00;padding-left:.75rem}
form{margin-top:2.5rem}
button{font:inherit;display:block;min-height:3rem;min-width:9rem;padding:.6rem 1rem;margin:0 0 2.5rem}
button:disabled{pointer-events:none}
.far{margin:10rem 0 15rem}";

/// Nothing runs and nothing is loaded except the script above, and no other page can show this one inside of it.
static RULES: LazyLock<String> = LazyLock::new(|| {
    let script = STANDARD.encode(Sha256::digest(REST));
    format!("default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script}'; base-uri 'none'; frame-ancestors 'none'")
});

pub fn show(entry: &Entry, missing: Option<String>, now: u64) -> Response {
    answer(StatusCode::OK, html(entry, missing, now))
}

/// Only a sentence. As plain text a phone shows it in letters that nobody can read.
pub fn say(status: StatusCode, sentence: &str) -> Response {
    answer(status, head("", sentence) + END)
}

fn answer(status: StatusCode, html: String) -> Response {
    let headers = [
        (CONTENT_SECURITY_POLICY, RULES.as_str()),
        // Nobody on the way may change the page. Cloudflare would replace the addresses in it.
        (CACHE_CONTROL, "no-store, no-transform"),
        // Not `no-referrer`, because then a press does not say that it comes from this page.
        (REFERRER_POLICY, "same-origin"),
    ];
    (status, headers, Html(html)).into_response()
}

fn head(again: &str, title: &str) -> String {
    format!("<!DOCTYPE html>
<html lang=\"en\" translate=\"no\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">{again}<title>Mail</title>
<style>{STYLE}</style></head><body>
<h1>{title}</h1>
")
}

const END: &str = "</body></html>\n";

pub(super) fn html(entry: &Entry, missing: Option<String>, now: u64) -> String {
    let time = match entry.expires().saturating_sub(now) as usize / 60 {
        0 => "You can decide for less than a minute.".to_string(),
        minutes => format!("You can decide for another {}.", count(minutes, "minute")),
    };
    let (title, text) = match entry.state {
        State::Waiting => ("Send this mail?", time.as_str()),
        State::Confirm => ("Really send it?", time.as_str()),
        State::Sending => ("It is being sent", "This page looks again by itself."),
        // It says yes to the second one too, so nobody here knows more.
        State::Sent => (
            "Sent",
            "Bridge has taken the mail. It sends the same text to the same people only once in 30 minutes.",
        ),
        State::Rejected => ("Nothing was sent", "You said no."),
        State::Expired => ("Nothing was sent", "The time to decide is over."),
        State::NotCertain => (
            "Not certain",
            "Look in your mailbox before you send it again.",
        ),
    };
    let again = match entry.state {
        State::Sending => "<meta http-equiv=\"refresh\" content=\"2\">",
        _ => "",
    };
    let mut page = head(again, title) + &format!("<p>{text}</p>\n");
    let problem = missing.unwrap_or_else(|| entry.problem.clone());
    if !problem.is_empty() {
        let problem = plain(&problem);
        page += &if entry.open() {
            format!(
                "<p class=\"problem\">Nothing was sent, the mail keeps waiting: {problem}</p>\n"
            )
        } else {
            format!("<p class=\"problem\">{problem}</p>\n")
        };
    }
    if let Some(mail) = &entry.mail {
        page += &shown(entry, mail);
    }
    page + END
}

fn shown(entry: &Entry, mail: &Mail) -> String {
    let mut out = String::new();
    let from = std::slice::from_ref(&mail.from);
    for (title, people) in [
        ("From", from),
        ("To", &mail.to),
        ("Cc", &mail.cc),
        ("Bcc", &mail.bcc),
    ] {
        for Person { address, name } in people {
            out += &format!("<p>{title}: <b><bdi>{}</bdi></b>", plain(address));
            if !name.is_empty() {
                out += &format!(", <bdi>{}</bdi>", plain(name));
            }
            out += "</p>\n";
        }
    }
    out += "<p>Names come from the assistant. The address decides who gets the mail.</p>\n";
    let length = count(mail.body.chars().count(), "character");
    // The first line break behind `<pre>` is not shown.
    out += &format!(
        "<p>Subject: <b><bdi>{}</bdi></b></p>\n<p>The text has {length}:</p>\n<pre dir=\"auto\">\n{}</pre>\n",
        plain(&mail.subject),
        plain(&mail.body)
    );
    for (number, file) in mail.attachments.iter().enumerate() {
        // In base64 four letters stand for three bytes.
        let size = file.content.len() / 4 * 3 - file.content.matches('=').count();
        let (name, size) = (plain(&file.name), count(size, "byte"));
        out += &if entry.open() {
            let link = format!("/approve/{}/files/{number}", entry.id);
            format!("<p>Attachment: <a href=\"{link}\" download=\"{}\"><bdi>{name}</bdi></a>, {size}</p>\n", escaped(&file.name))
        } else {
            format!("<p>Attachment: <bdi>{name}</bdi>, {size}</p>\n")
        };
    }
    if out.contains("<mark>") {
        out += "<p>The <mark>[marks]</mark> are not in the mail. They stand for what a screen does not show.</p>\n";
    }
    if entry.open() {
        out += &buttons(entry, mail);
    }
    out
}

/// The No stands where Send was, and the Yes far below everything that could be pressed on the page before.
fn buttons(entry: &Entry, mail: &Mail) -> String {
    let button = |class: &str, action: &str, value: &str, text: &str| {
        format!("<form class=\"{class}\" method=\"post\" action=\"/approve/{}/{action}\"><input type=\"hidden\" name=\"csrf\" value=\"{value}\"><button>{text}</button></form>\n", entry.id)
    };
    let no = "No, do not send";
    let steps = if entry.state == State::Waiting {
        button("", "send", &entry.first, "Send") + &button("", "reject", &entry.first, no)
    } else {
        let first = mail
            .receivers()
            .next()
            .map(|p| plain(&p.address))
            .unwrap_or_default();
        let all: BTreeSet<String> = mail.receivers().map(|p| p.address.to_lowercase()).collect();
        let more = match all.len() {
            0 | 1 => String::new(),
            all => format!(" and {} more", all - 1),
        };
        button("", "reject", &entry.second, no)
            + "<p>The button to send it is further down.</p>\n"
            + &button(
                "far",
                "confirm",
                &entry.second,
                &format!("Yes, send to <bdi>{first}</bdi>{more}"),
            )
    };
    format!("{steps}<script>{REST}</script>\n")
}

fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

fn escaped(text: &str) -> String {
    let text = text.replace('&', "&amp;").replace('<', "&lt;");
    text.replace('>', "&gt;").replace('"', "&quot;")
}

/// A text of others for the page: no HTML, and a mark for what a screen does not show, such as long gaps, piles of
/// accents and characters without a shape. Two of them hold an emoji together, that is fine.
pub(super) fn plain(text: &str) -> String {
    static HIDDEN: LazyLock<Regex> = LazyLock::new(|| {
        let empty = r"\x{115F}\x{1160}\x{2800}\x{3164}\x{FFA0}\x{FFFC}\x{1D159}";
        let gap = format!(r"(?P<gap>[\s{empty}]+)");
        let emoji = format!(r"[\p{{So}}\p{{Sk}}‼⁉ℹ〰↔◻◼◽◾⤴⤵--{empty}]\x{{FE0F}}?");
        let emoji = format!(r"(?P<emoji>{emoji}(\x{{200D}}{emoji})*|[0-9#*]\x{{FE0F}}\x{{20E3}})");
        let accents = r"(?P<accents>[\p{Mn}\p{Me}]{4,})";
        let hidden = r"[\p{Cc}\p{Cf}\p{Co}\p{Default_Ignorable_Code_Point}]";
        Regex::new(&format!("{gap}|{emoji}|{accents}|{hidden}")).expect("static regex")
    });
    let sign = |c: char| format!("<mark>[U+{:04X}]</mark>", c as u32);
    let mark = |found: &Captures| {
        let all = &found[0];
        if found.name("emoji").is_some() {
            return all.to_string();
        }
        if found.name("accents").is_some() {
            return format!("<mark>[{} accents]</mark>", all.chars().count());
        }
        if found.name("gap").is_none() {
            return all.chars().map(sign).collect();
        }
        let lines = all.matches('\n').count();
        let blanks = all.chars().count() - lines;
        if lines > 2 || blanks > 3 {
            // What starts on a new line does so here too, otherwise nobody could read a list.
            let line = if lines > 0 { "\n" } else { "" };
            let (lines, blanks) = (count(lines, "line break"), count(blanks, "blank"));
            return format!("{line}<mark>[gap: {lines}, {blanks}]</mark>");
        }
        // Everybody sees the blanks of normal texts.
        let normal = |c| " \n\t\u{a0}\u{202f}\u{3000}".contains(c);
        all.chars()
            .map(|c| if normal(c) { c.to_string() } else { sign(c) })
            .collect()
    };
    HIDDEN.replace_all(&escaped(text), mark).into_owned()
}
