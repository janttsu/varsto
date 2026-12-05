// SPDX-License-Identifier: AGPL-3.0-only
//! Formatted letters: the receiver's sanitiser (spec 93.6).
//!
//! A formatted letter body is a small subset of HTML. The sender's editor
//! writes it, but the receiver never trusts that: whatever arrives is parsed
//! into an allow-listed tree of events and written out again from that tree
//! alone. Nothing of the input text is copied through, so no input can
//! produce a tag, an attribute or a URL that the allow-list does not name.
//!
//! - Tags kept: `p br b strong i em u s del strike h1 h2 h3 ul ol li
//!   blockquote code pre a`. `div` becomes `p`, `h4`-`h6` become `h3`,
//!   `strong`/`em` stay `b`/`i`. Any other tag is dropped and its text is
//!   kept; `script style iframe object embed svg math template noscript
//!   head title textarea select option img video audio source link meta
//!   input button form canvas` are dropped with everything inside them, so
//!   no remote image or frame can load.
//! - Attributes: only `href` of `a`, and only a `http:`, `https:` or
//!   `mailto:` URL (control characters and white space are removed first,
//!   which is what a browser does too, so `java\tscript:` is not a way
//!   round). The output link carries `rel="noopener noreferrer nofollow"`
//!   and `target="_blank"`. No `style`, no `class`, no event handler.
//! - Text is decoded and escaped again, so a stray `<` or `&` is text.
//! - Nesting is closed in order and capped at [`MAX_DEPTH`].

/// Deepest nesting of kept tags; deeper tags are dropped, their text stays.
pub const MAX_DEPTH: usize = 24;
/// Longest `href` kept (bytes).
pub const MAX_HREF: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tag {
    P,
    B,
    I,
    U,
    S,
    H1,
    H2,
    H3,
    Ul,
    Ol,
    Li,
    Quote,
    Code,
    Pre,
    A,
}

impl Tag {
    fn name(self) -> &'static str {
        match self {
            Tag::P => "p",
            Tag::B => "b",
            Tag::I => "i",
            Tag::U => "u",
            Tag::S => "s",
            Tag::H1 => "h1",
            Tag::H2 => "h2",
            Tag::H3 => "h3",
            Tag::Ul => "ul",
            Tag::Ol => "ol",
            Tag::Li => "li",
            Tag::Quote => "blockquote",
            Tag::Code => "code",
            Tag::Pre => "pre",
            Tag::A => "a",
        }
    }
    fn block(self) -> bool {
        !matches!(self, Tag::B | Tag::I | Tag::U | Tag::S | Tag::Code | Tag::A)
    }
    fn from_name(n: &str) -> Option<Tag> {
        Some(match n {
            "p" | "div" => Tag::P,
            "b" | "strong" => Tag::B,
            "i" | "em" => Tag::I,
            "u" => Tag::U,
            "s" | "del" | "strike" => Tag::S,
            "h1" => Tag::H1,
            "h2" => Tag::H2,
            "h3" | "h4" | "h5" | "h6" => Tag::H3,
            "ul" => Tag::Ul,
            "ol" => Tag::Ol,
            "li" => Tag::Li,
            "blockquote" => Tag::Quote,
            "code" => Tag::Code,
            "pre" => Tag::Pre,
            "a" => Tag::A,
            _ => return None,
        })
    }
}

/// Elements without content or close tag, dropped.
const VOID_DROPPED: &[&str] = &[
    "img", "link", "meta", "input", "source", "base", "embed", "frame",
];

/// Elements dropped together with their content.
const DROP_WITH_CONTENT: &[&str] = &[
    "script", "style", "iframe", "object", "embed", "svg", "math", "template", "noscript", "head",
    "title", "textarea", "select", "option", "img", "video", "audio", "source", "link", "meta",
    "input", "button", "form", "canvas", "frame", "frameset", "applet", "base",
];

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ev {
    Text(String),
    Br,
    Open(Tag, Option<String>),
    Close(Tag),
}

/// Parse `input` into allow-listed events: balanced, nested at most
/// [`MAX_DEPTH`] deep.
fn events(input: &str) -> Vec<Ev> {
    let b = input.as_bytes();
    let mut out: Vec<Ev> = Vec::new();
    let mut stack: Vec<Tag> = Vec::new();
    let mut text = String::new();
    let mut i = 0;
    let flush = |text: &mut String, out: &mut Vec<Ev>| {
        if !text.is_empty() {
            out.push(Ev::Text(decode(text)));
            text.clear();
        }
    };
    while i < b.len() {
        if b[i] != b'<' {
            // Copy up to the next `<` (on a char boundary: `<` is ASCII).
            let end = input[i..].find('<').map_or(b.len(), |p| i + p);
            text.push_str(&input[i..end]);
            i = end;
            continue;
        }
        let rest = &input[i..];
        if rest.starts_with("<!--") {
            flush(&mut text, &mut out);
            i = rest.find("-->").map_or(b.len(), |p| i + p + 3);
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            flush(&mut text, &mut out);
            i = rest.find('>').map_or(b.len(), |p| i + p + 1);
            continue;
        }
        let closing = rest.starts_with("</");
        let name_start = if closing { 2 } else { 1 };
        let starts_name = rest
            .as_bytes()
            .get(name_start)
            .is_some_and(|c| c.is_ascii_alphabetic());
        if !starts_name {
            // A lone `<` is text.
            text.push('<');
            i += 1;
            continue;
        }
        let Some((tag_end, name, attrs)) = parse_tag(rest, name_start) else {
            // No closing `>`: the rest is text.
            text.push_str(rest);
            i = b.len();
            continue;
        };
        flush(&mut text, &mut out);
        i += tag_end;
        if closing {
            if let Some(t) = Tag::from_name(&name) {
                if let Some(pos) = stack.iter().rposition(|s| *s == t) {
                    while stack.len() > pos {
                        let top = stack.pop().expect("non-empty");
                        out.push(Ev::Close(top));
                    }
                }
            }
            continue;
        }
        if VOID_DROPPED.contains(&name.as_str()) {
            continue;
        }
        if DROP_WITH_CONTENT.contains(&name.as_str()) {
            // Skip to the matching close tag, or to the end.
            let lower = input[i..].to_ascii_lowercase();
            let needle = format!("</{name}");
            i = match lower.find(&needle) {
                Some(p) => {
                    let after = i + p;
                    input[after..].find('>').map_or(b.len(), |q| after + q + 1)
                }
                None => b.len(),
            };
            continue;
        }
        if name == "br" {
            out.push(Ev::Br);
            continue;
        }
        let Some(tag) = Tag::from_name(&name) else {
            continue;
        };
        if stack.len() >= MAX_DEPTH {
            continue;
        }
        // A paragraph inside an open paragraph ends it, as in a browser.
        if tag == Tag::P && stack.last() == Some(&Tag::P) {
            stack.pop();
            out.push(Ev::Close(Tag::P));
        }
        let href = if tag == Tag::A {
            attrs
                .iter()
                .find(|(k, _)| k == "href")
                .and_then(|(_, v)| safe_href(v))
        } else {
            None
        };
        stack.push(tag);
        out.push(Ev::Open(tag, href));
    }
    flush(&mut text, &mut out);
    while let Some(t) = stack.pop() {
        out.push(Ev::Close(t));
    }
    out
}

/// Parse a tag starting at `rest[0] == '<'`, name at `name_start`: the
/// length of the whole tag, its lower-case name and its attributes.
type ParsedTag = (usize, String, Vec<(String, String)>);

fn parse_tag(rest: &str, name_start: usize) -> Option<ParsedTag> {
    let b = rest.as_bytes();
    let mut i = name_start;
    let ns = i;
    while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' && b[i] != b'/' {
        i += 1;
    }
    let name = rest[ns..i].to_ascii_lowercase();
    let mut attrs = Vec::new();
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() {
            return None;
        }
        if b[i] == b'>' {
            return Some((i + 1, name, attrs));
        }
        let ks = i;
        while i < b.len()
            && !b[i].is_ascii_whitespace()
            && b[i] != b'='
            && b[i] != b'>'
            && b[i] != b'/'
        {
            i += 1;
        }
        let key = rest[ks..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut val = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vs = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                if i >= b.len() {
                    return None;
                }
                val = rest[vs..i].to_string();
                i += 1;
            } else {
                let vs = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                val = rest[vs..i].to_string();
            }
        }
        if !key.is_empty() && attrs.len() < 16 {
            attrs.push((key, val));
        }
    }
}

/// A link target the output may carry: `http`, `https` or `mailto`, with
/// control characters and white space removed, at most [`MAX_HREF`] bytes.
fn safe_href(raw: &str) -> Option<String> {
    let decoded = decode(raw);
    let url: String = decoded
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect();
    if url.is_empty() || url.len() > MAX_HREF {
        return None;
    }
    let lower = url.to_ascii_lowercase();
    let ok = lower.starts_with("http://") && lower.len() > 7
        || lower.starts_with("https://") && lower.len() > 8
        || lower.starts_with("mailto:") && lower.len() > 7;
    // A character the output would have to escape to stay inside the
    // attribute is escaped, not refused; `<` and `>` never belong in a URL.
    ok.then_some(url)
        .filter(|u| !u.contains(['<', '>', '"', '\'', '`']))
}

/// Decode the entities a letter may carry; an unknown one stays as text.
fn decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        let semi = rest.find(';').filter(|e| *e <= 10);
        let Some(e) = semi else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..e];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => ent
                .strip_prefix('#')
                .and_then(|n| {
                    if let Some(h) = n.strip_prefix(['x', 'X']) {
                        u32::from_str_radix(h, 16).ok()
                    } else {
                        n.parse::<u32>().ok()
                    }
                })
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn clean_text(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

fn escape(s: &str, out: &mut String) {
    for c in clean_text(s).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
}

/// The sanitised form of `input`: only allow-listed tags, no attribute but
/// a safe `href`. Idempotent: sanitising the output returns it unchanged.
pub fn sanitize_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ev in events(input) {
        match ev {
            Ev::Text(t) => escape(&t, &mut out),
            Ev::Br => out.push_str("<br>"),
            Ev::Open(Tag::A, Some(href)) => {
                out.push_str("<a href=\"");
                escape(&href, &mut out);
                out.push_str("\" rel=\"noopener noreferrer nofollow\" target=\"_blank\">");
            }
            // A link without a safe target stays an `a` the page cannot follow.
            Ev::Open(Tag::A, None) => out.push_str("<a>"),
            Ev::Open(t, _) => {
                out.push('<');
                out.push_str(t.name());
                out.push('>');
            }
            Ev::Close(t) => {
                out.push_str("</");
                out.push_str(t.name());
                out.push('>');
            }
        }
    }
    out
}

/// The text of a formatted body without markup: blocks on their own lines,
/// list items with `- ` or a number, links followed by their address. What
/// the command line shows of a formatted letter.
pub fn to_plain(html: &str) -> String {
    let mut out = String::new();
    let mut lists: Vec<(bool, u32)> = Vec::new();
    let mut hrefs: Vec<Option<String>> = Vec::new();
    let newline = |out: &mut String| {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
    };
    for ev in events(html) {
        match ev {
            Ev::Text(t) => out.push_str(&clean_text(&t)),
            Ev::Br => out.push('\n'),
            Ev::Open(t, href) => match t {
                Tag::Ul => lists.push((false, 0)),
                Tag::Ol => lists.push((true, 0)),
                Tag::Li => {
                    newline(&mut out);
                    let depth = lists.len().saturating_sub(1);
                    out.push_str(&"  ".repeat(depth));
                    match lists.last_mut() {
                        Some((true, n)) => {
                            *n += 1;
                            out.push_str(&format!("{n}. "));
                        }
                        _ => out.push_str("- "),
                    }
                }
                Tag::Quote => {
                    newline(&mut out);
                    out.push_str("> ");
                }
                Tag::A => hrefs.push(href),
                t if t.block() => newline(&mut out),
                _ => {}
            },
            Ev::Close(t) => match t {
                Tag::Ul | Tag::Ol => {
                    lists.pop();
                    newline(&mut out);
                }
                Tag::A => {
                    if let Some(Some(h)) = hrefs.pop() {
                        if !out.ends_with(&h) {
                            out.push_str(&format!(" ({h})"));
                        }
                    }
                }
                t if t.block() => newline(&mut out),
                _ => {}
            },
        }
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(s: &str) -> String {
        sanitize_html(s)
    }

    #[test]
    fn plain_formatting_survives() {
        assert_eq!(
            clean("<p>Hello <b>big</b> and <em>small</em></p><ul><li>one</li><li>two</li></ul>"),
            "<p>Hello <b>big</b> and <i>small</i></p><ul><li>one</li><li>two</li></ul>"
        );
        assert_eq!(
            clean("<h1>T</h1><blockquote>q</blockquote><pre>a\nb</pre>"),
            "<h1>T</h1><blockquote>q</blockquote><pre>a\nb</pre>"
        );
    }

    #[test]
    fn script_tags_and_their_content_are_gone() {
        let out = clean("a<script>alert(1)</script>b<SCRIPT src=x>evil()</SCRIPT>c");
        assert_eq!(out, "abc");
        assert_eq!(clean("a<script>never closed"), "a");
        // The split-tag trick leaves text, not a tag.
        let out = clean("<scr<script>ipt>alert(1)</scr</script>ipt>");
        assert!(!out.contains("<script"), "{out}");
        assert!(
            !out.contains('<') || !out.to_lowercase().contains("<s"),
            "{out}"
        );
    }

    #[test]
    fn event_handlers_and_styles_are_stripped() {
        let out = clean(
            "<p onclick=\"x()\" style=\"color:red\" class=a id=b>t</p><b onmouseover=x>b</b>\
             <a href=\"https://example.org/\" onclick=\"x()\" style=\"x\">l</a>",
        );
        assert_eq!(
            out,
            "<p>t</p><b>b</b><a href=\"https://example.org/\" rel=\"noopener noreferrer nofollow\" target=\"_blank\">l</a>"
        );
        assert!(!out.contains("onclick") && !out.contains("style"));
    }

    #[test]
    fn javascript_and_other_schemes_are_not_links() {
        for bad in [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "  javascript:alert(1)",
            "java\tscript:alert(1)",
            "java&#x09;script:alert(1)",
            "java&#10;script:alert(1)",
            "&#106;avascript:alert(1)",
            "data:text/html;base64,PHNjcmlwdD4=",
            "vbscript:x",
            "file:///etc/passwd",
            "//example.org/x",
            "/relative",
            "https://",
            "",
        ] {
            let out = clean(&format!("<a href=\"{bad}\">x</a>"));
            assert_eq!(out, "<a>x</a>", "{bad}");
        }
        for good in [
            "http://example.org/a?b=1&c=2",
            "https://example.org",
            "mailto:ann@example.org",
        ] {
            let out = clean(&format!("<a href='{good}'>x</a>"));
            assert!(out.starts_with("<a href=\""), "{good}: {out}");
            assert!(out.contains("rel=\"noopener noreferrer nofollow\""));
        }
        // An unquoted attribute and a quote inside the value stay inside.
        let out = clean("<a href=https://example.org/x\"onmouseover=\"y>x</a>");
        assert_eq!(out, "<a>x</a>");
    }

    #[test]
    fn remote_images_and_embeds_are_stripped() {
        for raw in [
            "<img src=\"https://tracker.example/p.gif\">",
            "<img src=x onerror=alert(1)>",
            "<iframe src=\"https://example.org\"></iframe>",
            "<svg onload=alert(1)><circle/></svg>",
            "<object data=x></object><embed src=x>",
            "<video src=x></video><audio src=x></audio>",
            "<link rel=stylesheet href=x><meta http-equiv=refresh content=0>",
            "<style>body{background:url(https://x)}</style>",
            "<form action=x><input name=a><button>b</button></form>",
        ] {
            let out = clean(&format!("a{raw}b"));
            assert_eq!(out, "ab", "{raw}");
        }
    }

    #[test]
    fn stray_markup_is_text_and_everything_is_escaped() {
        assert_eq!(clean("1 < 2 && 3 > 2"), "1 &lt; 2 &amp;&amp; 3 &gt; 2");
        assert_eq!(clean("a &lt;script&gt; b"), "a &lt;script&gt; b");
        assert_eq!(clean("<p>unclosed"), "<p>unclosed</p>");
        assert_eq!(clean("</b>x</i>"), "x");
        assert_eq!(clean("<b><i>x</b>y"), "<b><i>x</i></b>y");
        assert_eq!(clean("<!-- c --><!DOCTYPE html><?php x ?>t"), "t");
        assert_eq!(clean("x<"), "x&lt;");
        assert_eq!(clean("x<b"), "x&lt;b");
        assert_eq!(clean("a\u{0}b\u{7}c"), "abc");
    }

    #[test]
    fn sanitising_is_idempotent_and_depth_is_capped() {
        let nasty = "<div><div><p onclick=x><b><script>y</script>t</b></p></div></div>\
                     <a href='javascript:x'>l</a><img src=x><h5>h</h5>";
        let once = clean(nasty);
        assert_eq!(clean(&once), once);
        let deep = "<b>".repeat(500) + "x";
        let out = clean(&deep);
        assert_eq!(out.matches("<b>").count(), MAX_DEPTH);
        assert_eq!(out.matches("</b>").count(), MAX_DEPTH);
        assert!(out.contains('x'));
    }

    #[test]
    fn plain_rendering_of_formatted_text() {
        let html = clean(
            "<h1>Title</h1><p>Hi <b>you</b></p><ul><li>a</li><li>b</li></ul>\
             <ol><li>x</li><li>y</li></ol><blockquote>q</blockquote>\
             <a href=\"https://example.org/\">site</a>",
        );
        let text = to_plain(&html);
        assert_eq!(
            text,
            "Title\nHi you\n- a\n- b\n1. x\n2. y\n> q\nsite (https://example.org/)"
        );
    }
}
