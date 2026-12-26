//! Makes the HTML of a message harmless.
//!
//! `ammonia` parses it as a browser does, keeps only what the lists below name, and writes it again. No
//! attribute that takes an address is among them, so there is nothing to load and nowhere to go.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

use ammonia::{Builder, UrlRelative};

const TAGS: &[&str] = &[
    "a",
    "abbr",
    "address",
    "article",
    "aside",
    "b",
    "bdi",
    "bdo",
    "big",
    "blockquote",
    "br",
    "caption",
    "center",
    "cite",
    "code",
    "col",
    "colgroup",
    "dd",
    "del",
    "dfn",
    "div",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "font",
    "footer",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "i",
    "img",
    "ins",
    "kbd",
    "li",
    "main",
    "mark",
    "nav",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "samp",
    "section",
    "small",
    "span",
    "strike",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "time",
    "tr",
    "tt",
    "u",
    "ul",
    "var",
    "wbr",
];
/// Left out together with what is inside of them.
const DROPPED: &[&str] = &[
    "applet",
    "audio",
    "canvas",
    "iframe",
    "math",
    "noembed",
    "noframes",
    "noscript",
    "object",
    "plaintext",
    "script",
    "select",
    "style",
    "svg",
    "template",
    "textarea",
    "title",
    "video",
    "xmp",
];
/// Their values are numbers, colors and words.
const SIMPLE: &[&str] = &[
    "align",
    "bgcolor",
    "border",
    "cellpadding",
    "cellspacing",
    "color",
    "colspan",
    "dir",
    "face",
    "height",
    "lang",
    "rowspan",
    "size",
    "start",
    "valign",
    "width",
];
/// Longer HTML is cut before it comes here. The parser takes time with the square of the nesting: up to 1.5
/// seconds for hostile input of this size, and two minutes for 1 MiB. Mail programs cut at about 100 KB.
pub(super) const MAX_HTML: usize = 128 * 1024;
const MAX_SIMPLE: usize = 64;
const MAX_TEXT: usize = 500;

const HEAD: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" \
    content=\"default-src 'none'\"></head><body>";
const TAIL: &str = "</body></html>";

fn keep<'v>(_: &str, name: &str, value: &'v str) -> Option<Cow<'v, str>> {
    if name == "alt" {
        let end = value.char_indices().nth(MAX_TEXT);
        return Some(value[..end.map_or(value.len(), |(at, _)| at)].into());
    }
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "#%., -".contains(c);
    (value.len() <= MAX_SIMPLE && value.chars().all(is_plain)).then_some(value.into())
}

static CLEANER: LazyLock<Builder<'static>> = LazyLock::new(|| {
    let set = |names: &[&'static str]| names.iter().copied().collect::<HashSet<_>>();
    let mut builder = Builder::empty();
    builder
        .tags(set(TAGS))
        .clean_content_tags(set(DROPPED))
        .generic_attributes(set(SIMPLE))
        .tag_attributes(HashMap::from([("img", set(&["alt"]))]))
        .url_schemes(HashSet::new())
        .url_relative(UrlRelative::Deny)
        .link_rel(None)
        .strip_comments(true)
        .attribute_filter(keep);
    builder
});

/// A complete document that does nothing but show text, and how many pictures it left out.
pub(super) fn harmless(html: &str) -> (String, u32) {
    let body = CLEANER.clean(html).to_string();
    // In text and in values it would be escaped.
    let images = u32::try_from(body.matches("<img").count()).unwrap_or(u32::MAX);
    (format!("{HEAD}{body}{TAIL}"), images)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const VOID: &[&str] = &["br", "col", "hr", "img", "wbr"];

    fn body(html: &str) -> String {
        let (whole, _) = harmless(html);
        let body = whole.strip_prefix(HEAD).unwrap();
        body.strip_suffix(TAIL).unwrap().to_owned()
    }

    #[test]
    fn ordinary_mail_keeps_its_look() {
        for (html, expected) in [
            ("a &amp; b &lt;c&gt;", "a &amp; b &lt;c&gt;"),
            (
                "<p align=center>Hi<br/>you</p>",
                "<p align=\"center\">Hi<br>you</p>",
            ),
            (
                "<TABLE Width='100%'><tr><td>x",
                "<table width=\"100%\"><tbody><tr><td>x</td></tr></tbody></table>",
            ),
            ("1 < 2 and <3", "1 &lt; 2 and &lt;3"),
            ("<b>a<i>b</b>c</i>", "<b>a<i>b</i></b><i>c</i>"),
            (
                "<a href=\"https://example.com/?a=1&amp;b\">x</a>",
                "<a>x</a>",
            ),
            (
                "<html><head><title>t</title></head><body bgcolor=red>x</body></html>",
                "x",
            ),
            ("<!-- <b> --><!doctype html><?xml?>x", "x"),
        ] {
            assert_eq!(body(html), expected, "{html}");
        }
    }

    #[test]
    fn nothing_active_or_remote_remains() {
        for (html, expected) in [
            ("a<script>alert(1)</script>b", "ab"),
            ("a<SCRIPT src=//x>b</ScRiPt >c", "ac"),
            ("a<script>never closed <b>", "a"),
            ("<style>@import url(//x);</style>a", "a"),
            (
                "<b style=\"background:url(//x)\" onclick='x()'>a</b>",
                "<b>a</b>",
            ),
            (
                "<img src=//x onerror=alert(1) alt='a\"b'>",
                "<img alt=\"a&quot;b\">",
            ),
            ("<svg><script>x</script><image href=//x></svg>a", "a"),
            (
                "<base href=//x><meta http-equiv=refresh content='0;url=//x'><link rel=stylesheet href=//x>a",
                "a",
            ),
            (
                "<form action=//x><input name=p><button>Go</button></form>",
                "Go",
            ),
            (
                "<table><td background=//x bgcolor='red\" onload=\"x'>a",
                "<table><tbody><tr><td>a</td></tr></tbody></table>",
            ),
            ("<a href='javascript:alert(1)'>a</a>", "<a>a</a>"),
            ("<iframe srcdoc='<script>x</script>'></iframe>a", "a"),
            (
                "<math><mtext><style><img src=x onerror=x></style></math>a",
                "a",
            ),
            ("<b/onclick=x>a</b>", "<b>a</b>"),
            ("<b title='<script>'>a</b>", "<b>a</b>"),
            ("<<script>x</script>", "&lt;"),
            ("<b", ""),
            ("<b a='", ""),
        ] {
            assert_eq!(body(html), expected, "{html}");
        }
        assert_eq!(harmless("<img><IMG src=x>").1, 2);
    }

    /// Reads the output like the strictest parser: anything but the known tags in their exact form fails.
    fn assert_safe(html: &str) {
        let mut rest = html;
        let mut open = Vec::new();
        while let Some(at) = rest.find('<') {
            assert!(!rest[..at].contains('>'), "{html}");
            let end = rest.find('>').unwrap();
            let tag = &rest[at + 1..end];
            rest = &rest[end + 1..];
            if let Some(name) = tag.strip_prefix('/') {
                assert_eq!(open.pop(), Some(name), "{html}");
                continue;
            }
            let (name, attributes) = tag.split_once(' ').unwrap_or((tag, ""));
            assert!(TAGS.contains(&name), "{html}");
            if !VOID.contains(&name) {
                open.push(name);
            }
            let mut parts = attributes.split('"');
            while let Some(key) = parts.next().filter(|key| !key.is_empty()) {
                let key = key.trim().strip_suffix('=').unwrap();
                assert!(
                    SIMPLE.contains(&key) || (name, key) == ("img", "alt"),
                    "{html}"
                );
                assert!(parts.next().is_some(), "{html}");
            }
        }
        assert!(open.is_empty() && !rest.contains('>'), "{html}");
    }

    /// Text that turns into markup when it is parsed a second time, from the tests of ammonia.
    #[test]
    fn a_second_parser_finds_nothing_new() {
        for html in [
            r##"<svg><iframe><a title="</iframe><img src onerror=alert(1)>">test"##,
            "<svg><iframe>x</iframe></svg><iframe>x</iframe>",
            "<svg><foreignObject><table><path><xmp><!--</xmp><img title'--&gt;&lt;img src=1 onerror=alert(1)&gt;'>",
            "<svg><foreignObject><math><iframe><!--</iframe><img src onerror=alert(1)>-->",
            "<mglyph></mglyph>",
            "<math><mtext><div><mglyph>",
            "<math><mtext><mglyph>",
            "<math><mtext><table><mglyph><xmp><!--</xmp><img title='--&gt;&lt;img src=1 onerror=alert(1)&gt;'>",
            "<math><annotation-xml encoding='text/html'><xmp><!--</xmp><img title='--&gt;&lt;img src=1 onerror=alert(1)&gt;'>",
            "<math><annotation-xml encoding='image/svg+xml'><xmp><!--</xmp><img title='--&gt;&lt;img src=1 onerror=alert(1)&gt;'>",
            "<math><annotation-xml encoding='image/svg+xml'><svg>",
            "<math><mi><svg><iframe><!--</iframe><img src onerror=alert(1)>-->",
            "<svg><?xml-stylesheet src='slonser' ?></svg>",
            r#"<svg><?xml-stylesheet ><img src=x onerror="alert('Ammonia bypassed!!!')"> ?></svg>"#,
            "<select><selectedcontent></selectedcontent><option>X",
            "<select><style></select><img src onerror=xss()></style></select>",
            "<selectedcontent>x</selectedcontent><select><selectedcontent>x</selectedcontent></select>",
            "<a href=\"&#x6A&#x61&#x76&#x61&#x73&#x63&#x72&#x69&#x70&#x74&#x3A&#x61&#x6C&#x65&#x72&#x74\">x</a>",
            "<svg><a><animate attributeName=href values=javascript:alert(1) /><text>x</text></a></svg>",
        ] {
            let once = body(html);
            assert_safe(&once);
            assert_eq!(body(&once), once, "{html}");
        }
    }

    #[test]
    fn deep_nesting_takes_no_stack() {
        for part in ["<b>", "<x>", "<p><a>", "<table><td>"] {
            assert_safe(&body(&part.repeat(MAX_HTML / part.len())));
        }
    }

    proptest! {
        #[test]
        fn any_input_becomes_only_known_markup(
            parts in proptest::collection::vec(
                prop_oneof![
                    Just("<"), Just(">"), Just("\""), Just("'"), Just("="), Just("/"), Just(" "), Just("<!--"),
                    Just("-->"), Just("</"), Just("script"), Just("style"), Just("svg"), Just("b"), Just("img"),
                    Just("a"), Just("href"), Just("src"), Just("onclick"), Just("alt"), Just("width"),
                    Just("table"), Just("&lt;"), Just("é"), Just("\0"), Just("x"),
                ],
                0..60,
            )
        ) {
            assert_safe(&body(&parts.concat()));
        }
    }
}
