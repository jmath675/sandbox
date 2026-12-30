//! `google.api.http` path templates: `/v1/{name=agents/*}/tasks/{id}:run`.
use std::cmp::Ordering;

use percent_encoding::percent_decode_str;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Segment {
    // Declaration order is match priority: literals before wildcards.
    Literal(String),
    Any,
    Rest,
}

#[derive(Clone, Debug)]
struct Capture {
    field: String,
    start: usize,
    /// Exclusive end in template segments; `**` can only be last, so it runs to the path's end.
    end: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct Template {
    segments: Vec<Segment>,
    captures: Vec<Capture>,
    verb: Option<String>,
}

impl Template {
    pub fn parse(source: &str) -> Result<Self, String> {
        let error = |why: &str| format!("invalid path template {source:?}: {why}");
        let mut rest = source
            .strip_prefix('/')
            .ok_or_else(|| error("must start with '/'"))?;
        let mut template = Self {
            segments: Vec::new(),
            captures: Vec::new(),
            verb: None,
        };

        // The verb is whatever follows a ':' after the last '/' and the last '}'.
        let tail = rest.rfind(['/', '}']).map_or(0, |i| i + 1);
        if let Some(colon) = rest[tail..].find(':') {
            template.verb = Some(rest[tail + colon + 1..].to_owned());
            rest = &rest[..tail + colon];
        }
        loop {
            if let Some(variable) = rest.strip_prefix('{') {
                let (inner, after) = variable
                    .split_once('}')
                    .ok_or_else(|| error("unclosed '{'"))?;
                let (field, pattern) = inner.split_once('=').unwrap_or((inner, "*"));
                if field.is_empty() {
                    return Err(error("empty variable name"));
                }
                let start = template.segments.len();
                for part in pattern.split('/') {
                    template.push(part).map_err(error)?;
                }
                let end = template.segments.len();
                template.captures.push(Capture {
                    field: field.to_owned(),
                    start,
                    end,
                });
                rest = after;
            } else {
                let end = rest.find('/').unwrap_or(rest.len());
                template.push(&rest[..end]).map_err(error)?;
                rest = &rest[end..];
            }
            match rest.strip_prefix('/') {
                Some(next) => rest = next,
                None if rest.is_empty() => break,
                None => return Err(error("expected '/' after variable")),
            }
        }
        let last = template.segments.len() - 1;
        if template.segments[..last].contains(&Segment::Rest) {
            return Err(error("'**' must be the last segment"));
        }
        Ok(template)
    }

    fn push(&mut self, part: &str) -> Result<(), &'static str> {
        self.segments.push(match part {
            "" => return Err("empty segment"),
            "*" => Segment::Any,
            "**" => Segment::Rest,
            literal if literal.contains(['{', '}', '*']) => return Err("unsupported segment"),
            literal => Segment::Literal(literal.to_owned()),
        });
        Ok(())
    }

    pub fn fields(&self) -> impl Iterator<Item = &str> {
        self.captures.iter().map(|c| c.field.as_str())
    }

    /// Most specific first, so that the first match while scanning is the best one.
    pub fn priority(&self, other: &Self) -> Ordering {
        let no_verb = self.verb.is_none().cmp(&other.verb.is_none());
        no_verb.then_with(|| self.segments.cmp(&other.segments))
    }

    /// Matches a raw (still percent-encoded) path and returns decoded `(field, value)` pairs.
    /// The outer `None` means no match; `Err` means a value is not UTF-8.
    pub fn matches(&self, path: &str) -> Option<Result<Vec<(&str, String)>, String>> {
        let mut path = path.strip_prefix('/')?;
        if let Some(verb) = &self.verb {
            path = path.strip_suffix(verb.as_str())?.strip_suffix(':')?;
        }
        let parts: Vec<&str> = path.split('/').collect();
        let open_ended = self.segments.last() == Some(&Segment::Rest);
        let fixed = self.segments.len() - usize::from(open_ended);
        if parts.len() < fixed || (!open_ended && parts.len() != fixed) {
            return None;
        }
        let matched = self
            .segments
            .iter()
            .zip(&parts)
            .all(|(segment, part)| match segment {
                Segment::Literal(literal) => percent_decode_str(part).eq(literal.bytes()),
                Segment::Any => !part.is_empty(),
                Segment::Rest => true,
            });
        if !matched {
            return None;
        }
        Some(
            self.captures
                .iter()
                .map(|capture| self.extract(capture, &parts))
                .collect(),
        )
    }

    fn extract<'a>(
        &'a self,
        capture: &'a Capture,
        parts: &[&str],
    ) -> Result<(&'a str, String), String> {
        let segments = &self.segments[capture.start..capture.end];
        let open_ended = segments.last() == Some(&Segment::Rest);
        let end = if open_ended { parts.len() } else { capture.end };
        let multi = segments.len() > 1 || open_ended;
        let decoded: Result<Vec<String>, _> = parts[capture.start..end]
            .iter()
            .map(|part| {
                // In multi-segment values an encoded slash stays encoded, so that it cannot be
                // confused with a separator.
                let part = if multi {
                    part.replace("%2F", "%252F").replace("%2f", "%252f")
                } else {
                    (*part).to_owned()
                };
                percent_decode_str(&part)
                    .decode_utf8()
                    .map(|s| s.into_owned())
            })
            .collect();
        let value = decoded
            .map_err(|_| "path is not valid UTF-8".to_owned())?
            .join("/");
        Ok((&capture.field, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(template: &str, path: &str) -> Option<Vec<(String, String)>> {
        let template = Template::parse(template).unwrap();
        let pairs = template.matches(path)?.unwrap();
        Some(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    fn one(field: &str, value: &str) -> Option<Vec<(String, String)>> {
        Some(vec![(field.to_owned(), value.to_owned())])
    }

    #[test]
    fn captures() {
        assert_eq!(capture("/v1/{id}", "/v1/a%20b"), one("id", "a b"));
        assert_eq!(capture("/v1/{id}", "/v1/a%2Fb"), one("id", "a/b"));
        assert_eq!(capture("/v1/{id}", "/v1/a/b"), None);
        assert_eq!(capture("/v1/{id}", "/v1/"), None);
        assert_eq!(capture("/v1/{n=a/*}/t", "/v1/a/7/t"), one("n", "a/7"));
        assert_eq!(capture("/v1/{n=a/*}/t", "/v1/b/7/t"), None);
        assert_eq!(
            capture("/v1/{n=a/**}", "/v1/a/x%2Fy/z"),
            one("n", "a/x%2Fy/z")
        );
        assert_eq!(capture("/v1/{id}:run", "/v1/7:run"), one("id", "7"));
        assert_eq!(capture("/v1/{id}:run", "/v1/7"), None);
        assert_eq!(capture("/v1/tasks:run", "/v1/tasks:run"), Some(vec![]));
    }

    #[test]
    fn literals_and_verbs_win() {
        let mut all: Vec<_> = ["/v1/**", "/v1/{id}", "/v1/me", "/v1/{id}:run"]
            .map(|t| (t, Template::parse(t).unwrap()))
            .into();
        all.sort_by(|a, b| a.1.priority(&b.1));
        let order: Vec<_> = all.iter().map(|(source, _)| *source).collect();
        assert_eq!(order, ["/v1/{id}:run", "/v1/me", "/v1/{id}", "/v1/**"]);
    }

    #[test]
    fn rejects_bad_templates() {
        for bad in [
            "", "v1", "/v1//x", "/{id", "/{=x}", "/**/x", "/a{id}", "/{id}x",
        ] {
            assert!(Template::parse(bad).is_err(), "{bad} should be rejected");
        }
    }
}
