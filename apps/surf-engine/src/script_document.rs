// SPDX-License-Identifier: AGPL-3.0-only
//! Browser-owned presentation mutation controller. Does not execute scripts or fetch resources.

use crate::dom_edit::{element_by_id, set_text_content};
use alloc::vec::Vec;

use crate::css::{Selector, Stylesheet};
use crate::html::{Dom, NodeId, MAX_DEPTH};
use crate::layout::{self, Cfg, FieldKind, FragKind, ImgInfo, Measure, Page};
use crate::url::Url;

const MAX_ID_BYTES: usize = 256;
const MAX_TEXT_BYTES: usize = 4 * 1024;
pub const MAX_CLICK_LISTENERS: usize = 32;
pub const MAX_MOUNT_CHILDREN: usize = 32;
const MAX_MOVED_NODES: usize = 256;
const MAX_QUERY_VISITS: usize = 4096;
const MAX_CLASS_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    pub operations: usize,
    pub nodes: usize,
    pub bytes: usize,
}

impl Budget {
    pub const DEFAULT: Self = Self { operations: 256, nodes: 256, bytes: 64 * 1024 };
}

/// A generation is scoped to one controller. The caller must route messages to their
/// originating controller using trusted tab and worker identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Navigation(u64);

/// A renderer may carry the index from hit testing back to click_target, but
/// mutation handles are opaque and include their navigation generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScriptNode {
    navigation: Navigation,
    node: NodeId,
}

impl ScriptNode {
    pub fn render_index(self) -> NodeId { self.node }
}

/// Only local, presentation-only HTML names; notably no SVG, links, embeds,
/// custom elements, form fields or resource-bearing tags.
fn presentation_tag(tag: &str) -> bool {
    matches!(tag, "div" | "section" | "main" | "article" | "header" | "footer"
        | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "p" | "span" | "strong"
        | "em" | "small" | "code" | "pre" | "ul" | "ol" | "li" | "button")
}

/// No fetchable, executable, form, HTML, or inline style attributes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PresentationAttribute {
    Id,
    ClassName,
}

fn name_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_'
        || (!ch.is_ascii() && !ch.is_control() && !ch.is_whitespace())
}

fn plain_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else { return false; };
    let start = if first == '-' {
        chars.next().is_some_and(|c| c == '-' || name_start(c))
    } else {
        name_start(first)
    };
    start && chars.all(|ch| name_start(ch) || ch.is_ascii_digit() || ch == '-')
}

fn simple_selector(raw: &str) -> Option<Selector> {
    if raw.is_empty() || raw.len() > MAX_ID_BYTES + 1 { return None; }
    let mut selector = Selector::default();
    if let Some(id) = raw.strip_prefix('#') {
        if !plain_identifier(id) { return None; }
        selector.id = Some(id.into());
    } else if let Some(class) = raw.strip_prefix('.') {
        if !plain_identifier(class) { return None; }
        selector.classes.push(class.into());
    } else {
        let tag = raw.to_ascii_lowercase();
        if !presentation_tag(&tag) { return None; }
        selector.tag = Some(tag);
    }
    Some(selector)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MutationError {
    StaleNavigation,
    StaleLayout,
    InvalidInput,
    NoSuchElement,
    BudgetExhausted,
    DepthExceeded,
    ListenerLimit,
}

/// Opaque fixture-runtime callback ID. The browser maps it only in the
/// trusted worker instance bound to this controller and navigation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClickCallback(pub u32);

#[derive(Clone, Copy)]
struct RegisteredClick {
    node: NodeId,
    callback: ClickCallback,
}

/// Page and DOM provenance minted together by one controller. The layout is a
/// snapshot; caller routing still binds it to its original trusted tab.
pub struct ScriptLayout {
    navigation: Navigation,
    layout_revision: u64,
    page: Page,
}

impl ScriptLayout {
    pub fn page(&self) -> &Page { &self.page }
}

pub struct ScriptDocument {
    document: Dom,
    layout_revision: u64,
    managed_start: NodeId,
    navigation: Navigation,
    limit: Budget,
    remaining: Budget,
    clicks: Vec<RegisteredClick>,
}

impl ScriptDocument {
    pub fn new(document: Dom, limit: Budget) -> Self {
        let managed_start = document.nodes.len();
        Self { document, layout_revision: 0, managed_start, navigation: Navigation(0), limit, remaining: limit, clicks: Vec::new() }
    }

    pub fn document(&self) -> &Dom { &self.document }

    pub fn navigation(&self) -> Navigation { self.navigation }

    pub fn remaining(&self) -> Budget { self.remaining }

    /// On exhaustion of generation IDs, leave the current document intact.
    pub fn replace_document(&mut self, document: Dom) -> Option<Navigation> {
        let next = Navigation(self.navigation.0.checked_add(1)?);
        self.managed_start = document.nodes.len();
        self.document = document;
        self.navigation = next;
        self.layout_revision = 0;
        self.remaining = self.limit;
        self.clicks.clear();
        Some(next)
    }

    /// Find a live presentation mount point on the current document.
    pub fn element(&self, navigation: Navigation, id: &str) -> Result<ScriptNode, MutationError> {
        self.check_navigation(navigation)?;
        if id.is_empty() || id.len() > MAX_ID_BYTES { return Err(MutationError::InvalidInput); }
        let node = element_by_id(&self.document, id).ok_or(MutationError::NoSuchElement)?;
        self.presentation_depth(node)?;
        Ok(ScriptNode { navigation, node })
    }

    /// Limited querySelector: a single unescaped #id, .class or presentation
    /// tag. Return the first connected match in document order. Valid queries,
    /// including misses/visit-limit failures, spend one operation.
    pub fn query(&mut self, navigation: Navigation, raw: &str) -> Result<Option<ScriptNode>, MutationError> {
        self.check_navigation(navigation)?;
        let selector = simple_selector(raw).ok_or(MutationError::InvalidInput)?;
        self.check_budget(0, 0)?;
        self.charge(0, 0);

        // A stack of child cursors is bounded by tree depth, not sibling count.
        let mut frames = alloc::vec![(Dom::ROOT, 0)];
        let mut visited = 0;
        while let Some((parent, next)) = frames.last_mut() {
            let Some(&node) = self.document.nodes[*parent].children.get(*next) else {
                frames.pop();
                continue;
            };
            *next += 1;
            if visited == MAX_QUERY_VISITS { return Err(MutationError::BudgetExhausted); }
            visited += 1;
            if let Some(el) = self.document.element(node) {
                if matches!(el.tag.as_str(), "head" | "template" | "noscript" | "script" | "style" | "iframe" | "svg" | "math") {
                    continue;
                }
                if presentation_tag(&el.tag) && selector.matches(el) {
                    return Ok(Some(ScriptNode { navigation, node }));
                }
            }
            if !self.document.nodes[node].children.is_empty() {
                if frames.len() > MAX_DEPTH { return Err(MutationError::DepthExceeded); }
                frames.push((node, 0));
            }
        }
        Ok(None)
    }

    /// Set React-style id/className only on a live generated element. Writing an
    /// empty string removes the attribute. An accepted change invalidates prior
    /// hit-test frames because existing stylesheets can move or hide the node.
    pub fn set_presentation_attribute(
        &mut self, node: ScriptNode, attribute: PresentationAttribute, value: &str,
    ) -> Result<(), MutationError> {
        self.check_navigation(node.navigation)?;
        if node.node < self.managed_start { return Err(MutationError::NoSuchElement); }
        self.presentation_depth(node.node)?;
        let name = match attribute {
            PresentationAttribute::Id => {
                if value.len() > MAX_ID_BYTES || (!value.is_empty() && !plain_identifier(value)) {
                    return Err(MutationError::InvalidInput);
                }
                "id"
            }
            PresentationAttribute::ClassName => {
                if value.len() > MAX_CLASS_BYTES || !value.split_ascii_whitespace().all(plain_identifier)
                    || value.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\x0c' | '\r')) {
                    return Err(MutationError::InvalidInput);
                }
                "class"
            }
        };
        let attrs = match &mut self.document.nodes[node.node].kind {
            crate::html::NodeKind::Element(el) => &mut el.attrs,
            _ => return Err(MutationError::NoSuchElement),
        };
        let old = attrs.iter().position(|(key, _)| key == name);
        if match old { Some(i) => attrs[i].1 == value, None => value.is_empty() } { return Ok(()); }

        let bytes = if value.is_empty() { 0 } else { name.len() + value.len() };
        self.check_budget(0, bytes)?;
        let revision = self.layout_revision.checked_add(1).ok_or(MutationError::BudgetExhausted)?;
        let crate::html::NodeKind::Element(el) = &mut self.document.nodes[node.node].kind else {
            unreachable!("live presentation element checked above");
        };
        match (old, value.is_empty()) {
            (Some(i), true) => { el.attrs.remove(i); }
            (Some(i), false) => el.attrs[i].1 = value.into(),
            (None, false) => el.attrs.push((name.into(), value.into())),
            (None, true) => {}
        }
        self.layout_revision = revision;
        self.charge(0, bytes);
        Ok(())
    }

    /// The trusted fixture subset of createElement followed by appendChild:
    /// create a new live child, with no caller-supplied attributes. A button is
    /// explicitly non-submitting even when mounted inside an existing form.
    pub fn append_element(&mut self, parent: ScriptNode, tag: &str) -> Result<ScriptNode, MutationError> {
        self.check_navigation(parent.navigation)?;
        if tag.len() > 8 { return Err(MutationError::InvalidInput); }
        let tag = tag.to_ascii_lowercase();
        if !presentation_tag(&tag) { return Err(MutationError::InvalidInput); }
        self.check_parent(parent.node, tag == "button")?;
        let bytes = tag.len() + if tag == "button" { "type".len() + "button".len() } else { 0 };
        self.check_budget(1, bytes)?;
        let attrs = if tag == "button" { alloc::vec![("type".into(), "button".into())] }
                    else { alloc::vec::Vec::new() };
        let node = self.document.add_element(parent.node, &tag, attrs);
        self.charge(1, bytes);
        Ok(ScriptNode { navigation: parent.navigation, node })
    }

    /// Append one distinct literal Text node, without parsing markup or merging
    /// with its adjacent Text sibling.
    pub fn append_text(&mut self, parent: ScriptNode, text: &str) -> Result<ScriptNode, MutationError> {
        self.check_navigation(parent.navigation)?;
        if text.len() > MAX_TEXT_BYTES { return Err(MutationError::InvalidInput); }
        self.check_parent(parent.node, false)?;
        self.check_budget(1, text.len())?;
        let node = self.document.append_text_node(parent.node, text);
        self.charge(1, text.len());
        Ok(ScriptNode { navigation: parent.navigation, node })
    }

    /// Atomically replace one presentation element's children. Only connected
    /// nodes already managed by this fixture may move; source order is preserved.
    /// Duplicate inputs, ancestor/self cycles, overlapping input subtrees,
    /// unmanaged inputs and non-presentation contexts fail before mutation.
    pub fn replace_children(&mut self, parent: ScriptNode, children: &[ScriptNode]) -> Result<(), MutationError> {
        self.check_navigation(parent.navigation)?;
        if children.len() > MAX_MOUNT_CHILDREN { return Err(MutationError::InvalidInput); }
        let depth = self.presentation_depth(parent.node)?;
        self.check_parent(parent.node, false)?;

        let mut requested = Vec::with_capacity(children.len());
        for child in children {
            self.check_navigation(child.navigation)?;
            if child.node < self.managed_start { return Err(MutationError::NoSuchElement); }
            connected_depth(&self.document, child.node)?;
            if requested.contains(&child.node) { return Err(MutationError::InvalidInput); }
            requested.push(child.node);
        }
        if requested == self.document.nodes[parent.node].children { return Ok(()); }

        let mut walked = 0usize;
        let mut touches_button = false;
        for &root in &requested {
            let mut work = alloc::vec![(root, depth + 1)];
            while let Some((index, new_depth)) = work.pop() {
                if index == parent.node || (index != root && requested.contains(&index)) {
                    return Err(MutationError::InvalidInput);
                }
                if index < self.managed_start { return Err(MutationError::NoSuchElement); }
                if new_depth > MAX_DEPTH { return Err(MutationError::DepthExceeded); }
                walked += 1;
                let node = &self.document.nodes[index];
                if walked + work.len() + node.children.len() > MAX_MOVED_NODES {
                    return Err(MutationError::BudgetExhausted);
                }
                if matches!(&node.kind, crate::html::NodeKind::Element(el) if el.tag == "button") {
                    touches_button = true;
                }
                work.extend(node.children.iter().rev().map(|&child| (child, new_depth + 1)));
            }
        }
        self.check_parent(parent.node, touches_button)?;
        let bytes = requested.len() * core::mem::size_of::<NodeId>();
        self.check_budget(0, bytes)?;
        let revision = self.layout_revision.checked_add(1).ok_or(MutationError::BudgetExhausted)?;

        // Every input/path/limit was checked above; none of the moved nodes is
        // inside another input, so removing each from its old list is independent.
        for &index in &requested {
            let source = self.document.nodes[index].parent.expect("validated connected node");
            self.document.nodes[source].children.retain(|&child| child != index);
        }
        let old = core::mem::replace(&mut self.document.nodes[parent.node].children, requested);
        for detached in old { self.document.nodes[detached].parent = None; }
        for i in 0..self.document.nodes[parent.node].children.len() {
            let index = self.document.nodes[parent.node].children[i];
            self.document.nodes[index].parent = Some(parent.node);
        }

        self.prune_clicks();
        self.layout_revision = revision;
        self.charge(0, bytes);
        Ok(())
    }

    /// Lay out the exact controlled document together with its navigation
    /// provenance. Ordinary browser layouts do not create this click capability.
    #[allow(clippy::too_many_arguments)]
    pub fn layout_for_script(
        &self, sheet: &Stylesheet, cfg: &Cfg, measure: &mut dyn Measure, base: &Url,
        width: i32, visited: &dyn Fn(&str) -> bool, images: &[ImgInfo],
    ) -> ScriptLayout {
        let page = layout::layout_ex(&self.document, sheet, cfg, measure, base, width, visited, images);
        ScriptLayout { navigation: self.navigation, layout_revision: self.layout_revision, page }
    }

    /// Convert a trusted hit-test result on this exact snapshot into a live DOM
    /// target. Callers must never accept a hit-test result from a script message.
    pub fn click_rendered(&self, snapshot: &ScriptLayout, hit: FragKind) -> Result<ScriptNode, MutationError> {
        self.check_navigation(snapshot.navigation)?;
        if snapshot.layout_revision != self.layout_revision { return Err(MutationError::StaleLayout); }
        let FragKind::Button(field_index) = hit else { return Err(MutationError::NoSuchElement); };
        let field = snapshot.page.fields.get(field_index as usize).ok_or(MutationError::NoSuchElement)?;
        if field.kind != FieldKind::Hidden { return Err(MutationError::NoSuchElement); }
        self.click_target(snapshot.navigation, field.source_node)
    }

    /// Limited addEventListener("click", callback): only managed live buttons,
    /// no capture/once/bubbling options, duplicate pair is ignored. A new
    /// registration consumes one operation as well as a bounded live slot.
    pub fn register_click_listener(&mut self, button: ScriptNode, callback: ClickCallback) -> Result<bool, MutationError> {
        self.click_target(button.navigation, button.node)?;
        if self.clicks.iter().any(|entry| entry.node == button.node && entry.callback == callback) {
            return Ok(false);
        }
        if self.clicks.len() == MAX_CLICK_LISTENERS { return Err(MutationError::ListenerLimit); }
        self.check_budget(0, 0)?;
        self.clicks.push(RegisteredClick { node: button.node, callback });
        self.charge(0, 0);
        Ok(true)
    }

    /// Reclaim a registration even if the operation budget is exhausted. An
    /// absent pair is a no-op; successful removals cannot exceed additions.
    pub fn remove_click_listener(&mut self, button: ScriptNode, callback: ClickCallback) -> Result<bool, MutationError> {
        self.click_target(button.navigation, button.node)?;
        let Some(index) = self.clicks.iter().position(|entry| entry.node == button.node && entry.callback == callback)
            else { return Ok(false); };
        self.clicks.remove(index);
        Ok(true)
    }

    /// Check at delivery time using the actual trusted laid-out hit. Returned
    /// callback IDs are in registration order and for this navigation only;
    /// do not cache them across a worker handoff or navigation. This does not
    /// call callbacks or synthesize events.
    pub fn click_listeners(&self, snapshot: &ScriptLayout, hit: FragKind) -> Result<Vec<ClickCallback>, MutationError> {
        let target = self.click_rendered(snapshot, hit)?;
        Ok(self.clicks.iter().filter(|entry| entry.node == target.node).map(|entry| entry.callback).collect())
    }

    /// Accept a native rendered click only on a connected button created by this
    /// controller in the same document. Does not itself dispatch a JS listener.
    fn click_target(&self, navigation: Navigation, index: NodeId) -> Result<ScriptNode, MutationError> {
        self.check_navigation(navigation)?;
        let element = self.document.nodes.get(index).and_then(|_| self.document.element(index));
        if index < self.managed_start || !element.is_some_and(|e| e.tag == "button" && e.attr("type") == Some("button")) {
            return Err(MutationError::NoSuchElement);
        }
        self.presentation_depth(index)?;
        Ok(ScriptNode { navigation, node: index })
    }

    fn check_navigation(&self, navigation: Navigation) -> Result<(), MutationError> {
        if navigation != self.navigation { Err(MutationError::StaleNavigation) } else { Ok(()) }
    }

    fn presentation_depth(&self, node: NodeId) -> Result<usize, MutationError> {
        let n = self.document.nodes.get(node).ok_or(MutationError::NoSuchElement)?;
        if !matches!(&n.kind, crate::html::NodeKind::Element(el) if presentation_tag(&el.tag)) {
            return Err(MutationError::NoSuchElement);
        }
        connected_depth(&self.document, node)
    }

    fn check_parent(&self, node: NodeId, appending_button: bool) -> Result<(), MutationError> {
        if self.presentation_depth(node)? >= MAX_DEPTH { return Err(MutationError::DepthExceeded); }
        let mut cursor = Some(node);
        while let Some(index) = cursor {
            if let Some(el) = self.document.element(index) {
                if matches!(el.tag.as_str(), "a" | "script" | "style" | "template" | "noscript" | "svg" | "math" | "iframe")
                    || (appending_button && el.tag == "button") {
                    return Err(MutationError::InvalidInput);
                }
            }
            cursor = self.document.nodes[index].parent;
        }
        Ok(())
    }

    fn check_budget(&self, nodes: usize, bytes: usize) -> Result<(), MutationError> {
        if self.remaining.operations == 0 || nodes > self.remaining.nodes || bytes > self.remaining.bytes {
            Err(MutationError::BudgetExhausted)
        } else {
            Ok(())
        }
    }

    fn charge(&mut self, nodes: usize, bytes: usize) {
        self.remaining.operations -= 1;
        self.remaining.nodes -= nodes;
        self.remaining.bytes -= bytes;
    }

    /// Limited Element.textContent setter for a generated presentation node.
    /// The element's identity and its own listeners survive; replaced
    /// descendants are detached. Text is never parsed as markup.
    pub fn replace_text(&mut self, node: ScriptNode, text: &str) -> Result<(), MutationError> {
        self.check_navigation(node.navigation)?;
        if text.len() > MAX_TEXT_BYTES { return Err(MutationError::InvalidInput); }
        if node.node < self.managed_start { return Err(MutationError::NoSuchElement); }
        let depth = self.presentation_depth(node.node)?;
        if !text.is_empty() && depth >= MAX_DEPTH { return Err(MutationError::DepthExceeded); }
        let nodes = usize::from(!text.is_empty());
        self.check_budget(nodes, text.len())?;
        self.replace_literal(node.node, text, nodes)
    }

    /// Apply one literal text update. Charge new allocations cumulatively: replaced
    /// nodes may remain in the DOM arena until the next navigation.
    pub fn set_text(
        &mut self, navigation: Navigation, id: &str, text: &str,
    ) -> Result<(), MutationError> {
        self.check_navigation(navigation)?;
        if id.is_empty() || id.len() > MAX_ID_BYTES || text.len() > MAX_TEXT_BYTES {
            return Err(MutationError::InvalidInput);
        }
        let nodes = usize::from(!text.is_empty());
        self.check_budget(nodes, text.len())?;
        let element = element_by_id(&self.document, id).ok_or(MutationError::NoSuchElement)?;
        self.replace_literal(element, text, nodes)
    }

    fn replace_literal(&mut self, element: NodeId, text: &str, nodes: usize) -> Result<(), MutationError> {
        if !set_text_content(&mut self.document, element, text) {
            return Err(MutationError::NoSuchElement);
        }
        self.prune_clicks();
        self.charge(nodes, text.len());
        Ok(())
    }

    fn prune_clicks(&mut self) {
        let document = &self.document;
        self.clicks.retain(|entry| connected_depth(document, entry.node).is_ok());
    }

}

fn connected_depth(document: &Dom, mut current: NodeId) -> Result<usize, MutationError> {
    for depth in 1..=MAX_DEPTH + 1 {
        let item = document.nodes.get(current).ok_or(MutationError::NoSuchElement)?;
        current = item.parent.ok_or(MutationError::NoSuchElement)?;
        if current == Dom::ROOT { return Ok(depth); }
    }
    Err(MutationError::DepthExceeded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::parse;

    fn sample() -> Dom { parse("<p id=root>initial</p>") }

    fn text(doc: &ScriptDocument) -> alloc::string::String {
        let d = doc.document();
        d.text_of(element_by_id(d, "root").unwrap())
    }

    #[test]
    fn old_navigation_cannot_change_replacement_document() {
        let mut doc = ScriptDocument::new(sample(), Budget::DEFAULT);
        let old = doc.navigation();
        doc.set_text(old, "root", "first").unwrap();
        let new = doc.replace_document(sample()).unwrap();
        assert_ne!(old, new);
        assert_eq!(doc.set_text(old, "root", "late"), Err(MutationError::StaleNavigation));
        assert_eq!(doc.remaining(), Budget::DEFAULT);
        assert_eq!(text(&doc), "initial");
        doc.set_text(new, "root", "current").unwrap();
        assert_eq!(text(&doc), "current");
    }

    #[test]
    fn replaced_nodes_and_utf8_bytes_are_charged_cumulatively() {
        let mut doc = ScriptDocument::new(sample(), Budget { operations: 5, nodes: 2, bytes: 3 });
        let nav = doc.navigation();
        let before = doc.document().nodes.len();
        doc.set_text(nav, "root", "é").unwrap();
        assert_eq!(doc.remaining().bytes, 1);
        assert_eq!(doc.set_text(nav, "root", "é"), Err(MutationError::BudgetExhausted));
        assert_eq!(text(&doc), "é");
        doc.set_text(nav, "root", "a").unwrap();
        assert_eq!(doc.document().nodes.len(), before + 2);
        doc.set_text(nav, "root", "").unwrap();
        assert_eq!(doc.document().nodes.len(), before + 2);
        assert_eq!(doc.remaining(), Budget { operations: 2, nodes: 0, bytes: 0 });
    }

    #[test]
    fn exhausted_node_or_operation_allowance_prevents_extra_mutation() {
        let mut doc = ScriptDocument::new(sample(), Budget { operations: 2, nodes: 1, bytes: 20 });
        let nav = doc.navigation();
        doc.set_text(nav, "root", "x").unwrap();
        assert_eq!(doc.set_text(nav, "root", "y"), Err(MutationError::BudgetExhausted));
        doc.set_text(nav, "root", "").unwrap();
        assert_eq!(doc.set_text(nav, "root", ""), Err(MutationError::BudgetExhausted));
    }

    #[test]
    fn absent_or_oversized_input_leaves_document_and_budget_unchanged() {
        let mut doc = ScriptDocument::new(sample(), Budget::DEFAULT);
        let nav = doc.navigation();
        let long = "x".repeat(MAX_TEXT_BYTES + 1);
        assert_eq!(doc.set_text(nav, "missing", "value"), Err(MutationError::NoSuchElement));
        assert_eq!(doc.set_text(nav, "root", &long), Err(MutationError::InvalidInput));
        assert_eq!(doc.set_text(nav, "", "value"), Err(MutationError::InvalidInput));
        assert_eq!(doc.remaining(), Budget::DEFAULT);
        assert_eq!(text(&doc), "initial");
    }

    struct PixelMeasure;
    impl Measure for PixelMeasure {
        fn width(&mut self, txt: &str, _: crate::layout::FontSpec) -> i32 { txt.chars().count() as i32 * 8 }
        fn line_height(&mut self, _: crate::layout::FontSpec) -> i32 { 16 }
        fn field_width(&mut self, chars: usize) -> i32 { chars as i32 * 8 }
    }

    fn render(doc: &ScriptDocument) -> ScriptLayout {
        doc.layout_for_script(&Stylesheet::new(), &Cfg::pixels(), &mut PixelMeasure,
                              &Url::parse("https://example.test/").unwrap(), 640, &|_| false, &[])
    }

    #[test]
    fn presentation_nodes_layout_as_literal_text_and_non_submitting_button() {
        let mut doc = ScriptDocument::new(parse("<form action=/submit><div id=root></div><button id=original>Classic</button></form>"),
                                          Budget::DEFAULT);
        let nav = doc.navigation();
        let root = doc.element(nav, "root").unwrap();
        let block = doc.append_element(root, "SECTION").unwrap();
        let first = doc.append_text(block, "<img src=outside>").unwrap();
        let second = doc.append_text(block, " Vite").unwrap();
        assert_ne!(first, second);
        let button = doc.append_element(block, "button").unwrap();
        doc.append_text(button, "Clicks: 0").unwrap();

        let snapshot = render(&doc);
        let view = snapshot.page();
        let frags: alloc::vec::Vec<_> = view.lines.iter().flat_map(|line| &line.frags).collect();
        let output = frags.iter().map(|f| f.text.as_str()).collect::<alloc::vec::Vec<_>>().join(" ");
        assert!(output.contains("<img src=outside> Vite"));
        let click = frags.iter().find(|f| f.text == "Clicks: 0").unwrap();
        let FragKind::Button(field) = click.kind else { panic!("button did not render"); };
        assert_eq!(view.fields[field as usize].kind, FieldKind::Hidden, "not a submit control");
        assert!(view.links.is_empty());
        assert_eq!(doc.click_rendered(&snapshot, click.kind), Ok(button));
        assert_eq!(doc.click_rendered(&snapshot, FragKind::Text), Err(MutationError::NoSuchElement));
        assert_eq!(doc.click_rendered(&snapshot, FragKind::Button(u32::MAX)), Err(MutationError::NoSuchElement));
        let classic = frags.iter().find(|f| f.text == "Classic").unwrap();
        assert_eq!(doc.click_rendered(&snapshot, classic.kind), Err(MutationError::NoSuchElement));
    }

    #[test]
    fn rejecting_stale_or_detached_handles_does_not_spend_phase_budget() {
        let limit = Budget { operations: 4, nodes: 3, bytes: 25 };
        let mut doc = ScriptDocument::new(sample(), limit);
        let old = doc.navigation();
        let root = doc.element(old, "root").unwrap();
        let group = doc.append_element(root, "span").unwrap();
        let button = doc.append_element(group, "button").unwrap();
        doc.append_text(button, "é").unwrap();
        assert_eq!(doc.remaining(), Budget { operations: 1, nodes: 0, bytes: 3 });
        assert_eq!(doc.append_text(button, ""), Err(MutationError::BudgetExhausted));
        doc.set_text(old, "root", "").unwrap();
        let exhausted = doc.remaining();
        assert_eq!(doc.append_text(group, "late"), Err(MutationError::NoSuchElement));
        assert_eq!(doc.click_target(old, button.render_index()), Err(MutationError::NoSuchElement));
        assert_eq!(doc.remaining(), exhausted);

        let new = doc.replace_document(sample()).unwrap();
        assert_eq!(doc.append_element(root, "div"), Err(MutationError::StaleNavigation));
        assert_eq!(doc.click_target(old, button.render_index()), Err(MutationError::StaleNavigation));
        let root = doc.element(new, "root").unwrap();
        assert_eq!(doc.append_element(root, "script"), Err(MutationError::InvalidInput));
        let long = "x".repeat(MAX_TEXT_BYTES + 1);
        assert_eq!(doc.append_text(root, &long), Err(MutationError::InvalidInput));
        assert_eq!(doc.remaining(), limit);
    }

    #[test]
    fn non_presentation_ancestry_and_depth_are_denied_before_budget_changes() {
        use alloc::string::String;

        let mut too_deep = String::new();
        for _ in 1..MAX_DEPTH { too_deep.push_str("<div>"); }
        too_deep.push_str("<div id=deep></div>");
        let mut doc = ScriptDocument::new(parse(&too_deep), Budget::DEFAULT);
        let nav = doc.navigation();
        let deep = doc.element(nav, "deep").unwrap();
        assert_eq!(doc.append_text(deep, "x"), Err(MutationError::DepthExceeded));
        assert_eq!(doc.remaining(), Budget::DEFAULT);

        let nav = doc.replace_document(parse("<a href=/navigate><span id=click></span></a><button id=button><span id=nested></span></button>")).unwrap();
        let click = doc.element(nav, "click").unwrap();
        let nested = doc.element(nav, "nested").unwrap();
        assert_eq!(doc.append_text(click, "x"), Err(MutationError::InvalidInput));
        assert_eq!(doc.append_element(nested, "button"), Err(MutationError::InvalidInput));
        assert_eq!(doc.remaining(), Budget::DEFAULT);
    }


    #[test]
    fn rendered_field_mapping_rejects_detach_and_reused_index_after_navigation() {
        let markup = "<div id=root></div><input type=hidden><button type=button>Static</button>";
        let mut doc = ScriptDocument::new(parse(markup), Budget::DEFAULT);
        let old = doc.navigation();
        let root = doc.element(old, "root").unwrap();
        let button = doc.append_element(root, "button").unwrap();
        doc.append_text(button, "Live").unwrap();

        let snapshot = render(&doc);
        let live_hit = snapshot.page().lines.iter().flat_map(|line| &line.frags)
            .find(|frag| frag.text == "Live").unwrap().kind;
        let static_hit = snapshot.page().lines.iter().flat_map(|line| &line.frags)
            .find(|frag| frag.text == "Static").unwrap().kind;
        assert_eq!(doc.click_rendered(&snapshot, live_hit), Ok(button));
        assert_eq!(doc.click_rendered(&snapshot, static_hit), Err(MutationError::NoSuchElement));

        doc.set_text(old, "root", "").unwrap();
        assert_eq!(doc.click_rendered(&snapshot, live_hit), Err(MutationError::NoSuchElement));

        let new = doc.replace_document(parse(markup)).unwrap();
        let root = doc.element(new, "root").unwrap();
        let new_button = doc.append_element(root, "button").unwrap();
        doc.append_text(new_button, "Next").unwrap();
        assert_eq!(button.render_index(), new_button.render_index(), "arena index is reused");
        assert_eq!(doc.click_rendered(&snapshot, live_hit), Err(MutationError::StaleNavigation));
        let next = render(&doc);
        let next_hit = next.page().lines.iter().flat_map(|line| &line.frags)
            .find(|frag| frag.text == "Next").unwrap().kind;
        assert_eq!(next_hit, live_hit, "layout field index is also reused");
        assert_eq!(doc.click_rendered(&next, next_hit), Ok(new_button));
    }


    fn build_counter(doc: &mut ScriptDocument, label: &str) -> ScriptNode {
        let root = doc.element(doc.navigation(), "root").unwrap();
        let button = doc.append_element(root, "button").unwrap();
        doc.append_text(button, label).unwrap();
        button
    }

    fn named_hit(snapshot: &ScriptLayout, label: &str) -> FragKind {
        snapshot.page().lines.iter().flat_map(|line| &line.frags)
            .find(|frag| frag.text == label).unwrap().kind
    }

    #[test]
    fn click_listeners_register_deduplicate_deliver_in_order_and_remove() {
        let dom = parse("<div id=root></div><button id=static type=button>Static</button>");
        let mut doc = ScriptDocument::new(dom, Budget::DEFAULT);
        let one = build_counter(&mut doc, "First");
        let two = build_counter(&mut doc, "Second");
        let native = doc.element(doc.navigation(), "static").unwrap();
        let a = ClickCallback(1);
        let b = ClickCallback(2);
        let before = doc.remaining();
        assert_eq!(doc.register_click_listener(native, a), Err(MutationError::NoSuchElement));
        assert_eq!(doc.register_click_listener(one, a), Ok(true));
        assert_eq!(doc.register_click_listener(one, b), Ok(true));
        assert_eq!(doc.register_click_listener(one, a), Ok(false));
        assert_eq!(doc.register_click_listener(two, b), Ok(true));
        assert_eq!(doc.remaining().operations, before.operations - 3);
        let snapshot = render(&doc);
        let first = named_hit(&snapshot, "First");
        let second = named_hit(&snapshot, "Second");
        assert_eq!(doc.click_listeners(&snapshot, first), Ok(alloc::vec![a, b]));
        assert_eq!(doc.click_listeners(&snapshot, second), Ok(alloc::vec![b]));
        assert_eq!(doc.remove_click_listener(one, a), Ok(true));
        assert_eq!(doc.remove_click_listener(one, a), Ok(false));
        assert_eq!(doc.click_listeners(&snapshot, first), Ok(alloc::vec![b]));
        assert_eq!(doc.click_listeners(&snapshot, named_hit(&snapshot, "Static")), Err(MutationError::NoSuchElement));
    }

    #[test]
    fn old_snapshots_do_not_target_new_buttons_and_detach_reclaims_slots() {
        let markup = "<div id=root></div>";
        let mut doc = ScriptDocument::new(parse(markup), Budget::DEFAULT);
        let nav = doc.navigation();
        let previous = build_counter(&mut doc, "Previous");
        doc.register_click_listener(previous, ClickCallback(5)).unwrap();
        let old = render(&doc);
        let old_hit = named_hit(&old, "Previous");
        doc.set_text(nav, "root", "").unwrap();
        assert!(doc.clicks.is_empty());
        let next = build_counter(&mut doc, "Next");
        doc.register_click_listener(next, ClickCallback(6)).unwrap();
        let fresh = render(&doc);
        let fresh_hit = named_hit(&fresh, "Next");
        assert_eq!(old_hit, fresh_hit, "the rendered field index is reused");
        assert_eq!(doc.click_listeners(&old, old_hit), Err(MutationError::NoSuchElement));
        assert_eq!(doc.click_listeners(&fresh, fresh_hit), Ok(alloc::vec![ClickCallback(6)]));

        doc.replace_document(parse(markup)).unwrap();
        let current = build_counter(&mut doc, "Current");
        assert_eq!(current.render_index(), previous.render_index());
        assert_eq!(doc.register_click_listener(previous, ClickCallback(7)), Err(MutationError::StaleNavigation));
        assert_eq!(doc.remove_click_listener(next, ClickCallback(6)), Err(MutationError::StaleNavigation));
        assert_eq!(doc.click_listeners(&fresh, fresh_hit), Err(MutationError::StaleNavigation));
        let current_snapshot = render(&doc);
        assert!(doc.click_listeners(&current_snapshot, named_hit(&current_snapshot, "Current")).unwrap().is_empty());
    }

    #[test]
    fn listeners_obey_both_live_count_and_cumulative_navigation_budget() {
        let mut doc = ScriptDocument::new(parse("<div id=root></div>"), Budget {
            operations: MAX_CLICK_LISTENERS + 2, ..Budget::DEFAULT
        });
        let button = build_counter(&mut doc, "Count");
        for i in 0..MAX_CLICK_LISTENERS {
            assert_eq!(doc.register_click_listener(button, ClickCallback(i as u32)), Ok(true));
        }
        let excess = ClickCallback(MAX_CLICK_LISTENERS as u32);
        assert_eq!(doc.register_click_listener(button, excess), Err(MutationError::ListenerLimit));
        assert_eq!(doc.remove_click_listener(button, ClickCallback(0)), Ok(true));
        assert_eq!(doc.register_click_listener(button, excess), Err(MutationError::BudgetExhausted));
        let snapshot = render(&doc);
        assert_eq!(doc.click_listeners(&snapshot, named_hit(&snapshot, "Count")).unwrap().len(), MAX_CLICK_LISTENERS - 1);
    }


    #[test]
    fn vite_style_text_content_updates_same_button_without_duplicate_text_or_listener_loss() {
        let fixture = include_str!("../tests/fixtures/vite-entry/index.html");
        let mut doc = ScriptDocument::new(parse(fixture), Budget::DEFAULT);
        let root = doc.element(doc.navigation(), "root").unwrap();
        let heading = doc.append_element(root, "h1").unwrap();
        doc.replace_text(heading, "Surf module ready").unwrap();
        let button = doc.append_element(root, "button").unwrap();
        doc.replace_text(button, "Count: 0").unwrap();
        let listener = ClickCallback(27);
        doc.register_click_listener(button, listener).unwrap();
        let mut shown = "Count: 0";
        for next in ["Count: 1", "Count: 2", "<img src=outside> Count: 3"] {
            let frame = render(&doc);
            let hit = named_hit(&frame, shown);
            assert_eq!(doc.click_listeners(&frame, hit), Ok(alloc::vec![listener]));
            assert_eq!(doc.click_rendered(&frame, hit), Ok(button));
            doc.replace_text(button, next).unwrap();
            assert_eq!(doc.document().text_of(button.render_index()), next);
            assert_eq!(doc.document().nodes[button.render_index()].children.len(), 1);
            assert!(doc.document().find_tag("img").is_none());
            shown = next;
        }
        let frame = render(&doc);
        assert!(frame.page().links.is_empty());
        assert_eq!(doc.click_listeners(&frame, named_hit(&frame, shown)), Ok(alloc::vec![listener]));
    }

    #[test]
    fn typed_text_replacement_discards_detached_targets_and_charges_utf8_cumulatively() {
        // span tag (4), initial é (2), and replacement x (1) consume seven bytes.
        let mut doc = ScriptDocument::new(sample(), Budget { operations: 5, nodes: 3, bytes: 7 });
        let nav = doc.navigation();
        let root = doc.element(nav, "root").unwrap();
        assert_eq!(doc.replace_text(root, "no"), Err(MutationError::NoSuchElement), "typed setter is managed-node only");
        let span = doc.append_element(root, "span").unwrap();
        doc.replace_text(span, "é").unwrap();
        assert_eq!(doc.replace_text(span, "é"), Err(MutationError::BudgetExhausted));
        assert_eq!(doc.document().text_of(span.render_index()), "é");
        doc.replace_text(span, "x").unwrap();
        assert_eq!(doc.remaining(), Budget { operations: 2, nodes: 0, bytes: 0 });
        doc.set_text(nav, "root", "").unwrap();
        let remaining = doc.remaining();
        assert_eq!(doc.replace_text(span, ""), Err(MutationError::NoSuchElement));
        assert_eq!(doc.remaining(), remaining);
        doc.replace_document(sample()).unwrap();
        assert_eq!(doc.replace_text(span, "stale"), Err(MutationError::StaleNavigation));
    }


    #[test]
    fn replace_children_mounts_fixture_subset_atomically_and_invalidates_old_layout() {
        let dom = parse("<main id=root><p>Old</p></main><div id=staging></div>");
        let mut doc = ScriptDocument::new(dom, Budget::DEFAULT);
        let root = doc.element(doc.navigation(), "root").unwrap();
        let staging = doc.element(doc.navigation(), "staging").unwrap();
        let prior = doc.append_element(root, "button").unwrap();
        doc.replace_text(prior, "Previous").unwrap();
        doc.register_click_listener(prior, ClickCallback(1)).unwrap();
        let heading = doc.append_element(staging, "h1").unwrap();
        let button = doc.append_element(staging, "button").unwrap();
        doc.replace_text(heading, "Surf module ready").unwrap();
        doc.replace_text(button, "Count: 0").unwrap();
        doc.register_click_listener(button, ClickCallback(2)).unwrap();

        let old = render(&doc);
        let old_button_hit = named_hit(&old, "Count: 0");
        let before = doc.remaining();
        doc.replace_children(root, &[heading, button]).unwrap();
        assert_eq!(doc.remaining(), Budget { operations: before.operations - 1, nodes: before.nodes,
            bytes: before.bytes - 2 * core::mem::size_of::<NodeId>() });
        assert_eq!(doc.document().nodes[root.render_index()].children, alloc::vec![heading.render_index(), button.render_index()]);
        assert!(doc.document().nodes[staging.render_index()].children.is_empty());
        assert_eq!(doc.document().nodes[prior.render_index()].parent, None);
        assert!(doc.clicks.iter().all(|entry| entry.node != prior.render_index()));
        assert_eq!(doc.replace_text(prior, "late"), Err(MutationError::NoSuchElement));
        assert_eq!(doc.click_listeners(&old, old_button_hit), Err(MutationError::StaleLayout));
        let current = render(&doc);
        let hit = named_hit(&current, "Count: 0");
        assert_eq!(doc.click_listeners(&current, hit), Ok(alloc::vec![ClickCallback(2)]));
        assert_eq!(doc.click_rendered(&current, hit), Ok(button));
        assert_eq!(doc.replace_children(root, &[heading, button]), Ok(()), "identical children are a no-op");
        assert_eq!(doc.click_rendered(&current, hit), Ok(button), "no-op does not invalidate current layout");
        doc.replace_children(root, &[button, heading]).unwrap();
        assert_eq!(doc.document().nodes[root.render_index()].children, alloc::vec![button.render_index(), heading.render_index()]);
        assert_eq!(doc.click_rendered(&current, hit), Err(MutationError::StaleLayout));
    }

    #[test]
    fn invalid_mount_is_non_mutating_even_after_valid_first_input() {
        let markup = "<div id=root></div><div id=elsewhere></div>";
        let mut doc = ScriptDocument::new(parse(markup), Budget::DEFAULT);
        let nav = doc.navigation();
        let root = doc.element(nav, "root").unwrap();
        let elsewhere = doc.element(nav, "elsewhere").unwrap();
        let a = doc.append_element(root, "div").unwrap();
        let b = doc.append_element(a, "span").unwrap();
        let c = doc.append_element(elsewhere, "button").unwrap();
        doc.replace_text(c, "Move").unwrap();
        let before = doc.remaining();
        let snapshot = render(&doc);
        let hit = named_hit(&snapshot, "Move");
        assert_eq!(doc.replace_children(b, &[c, a]), Err(MutationError::InvalidInput), "ancestor cycle");
        assert_eq!(doc.replace_children(a, &[a]), Err(MutationError::InvalidInput), "self cycle");
        assert_eq!(doc.replace_children(root, &[a, b]), Err(MutationError::InvalidInput), "overlapping inputs");
        assert_eq!(doc.replace_children(root, &[c, c]), Err(MutationError::InvalidInput), "duplicate input");
        assert_eq!(doc.replace_children(root, &[c, elsewhere]), Err(MutationError::NoSuchElement), "unmanaged node");
        assert_eq!(doc.replace_children(root, &[c; MAX_MOUNT_CHILDREN + 1]), Err(MutationError::InvalidInput), "entry limit");
        assert_eq!(doc.document().nodes[root.render_index()].children, alloc::vec![a.render_index()]);
        assert_eq!(doc.document().nodes[elsewhere.render_index()].children, alloc::vec![c.render_index()]);
        assert_eq!(doc.remaining(), before);
        assert_eq!(doc.click_rendered(&snapshot, hit), Ok(c), "failure does not invalidate current layout");

        let next = doc.replace_document(parse(markup)).unwrap();
        let new_root = doc.element(next, "root").unwrap();
        assert_eq!(doc.replace_children(new_root, &[c]), Err(MutationError::StaleNavigation));
        assert_eq!(doc.replace_children(root, &[]), Err(MutationError::StaleNavigation));
    }

    #[test]
    fn mount_depth_interactive_context_and_byte_budget_are_checked_before_moving() {
        let dom = parse("<div id=root></div><div id=stage></div>");
        let mut doc = ScriptDocument::new(dom, Budget { bytes: 4 + core::mem::size_of::<NodeId>() - 1, ..Budget::DEFAULT });
        let root = doc.element(doc.navigation(), "root").unwrap();
        let stage = doc.element(doc.navigation(), "stage").unwrap();
        let child = doc.append_element(stage, "span").unwrap();
        assert_eq!(doc.replace_children(root, &[child]), Err(MutationError::BudgetExhausted));
        assert_eq!(doc.document().nodes[child.render_index()].parent, Some(stage.render_index()));

        // The small byte budget above is deliberately insufficient for buttons.
        let mut doc = ScriptDocument::new(parse("<div id=root></div><div id=stage></div>"), Budget::DEFAULT);
        let root = doc.element(doc.navigation(), "root").unwrap();
        let stage = doc.element(doc.navigation(), "stage").unwrap();
        let outer = doc.append_element(root, "button").unwrap();
        let wrapper = doc.append_element(stage, "span").unwrap();
        let button = doc.append_element(wrapper, "button").unwrap();
        assert_eq!(doc.replace_children(outer, &[wrapper]), Err(MutationError::InvalidInput));
        let mut deep = root;
        for _ in 1..MAX_DEPTH - 1 { deep = doc.append_element(deep, "div").unwrap(); }
        assert_eq!(doc.replace_children(deep, &[wrapper]), Err(MutationError::DepthExceeded));
        assert_eq!(doc.document().nodes[wrapper.render_index()].parent, Some(stage.render_index()));
        assert_eq!(doc.document().nodes[button.render_index()].parent, Some(wrapper.render_index()));
    }


    #[test]
    fn mount_subtree_scan_is_bounded_even_with_larger_document_budget() {
        let dom = parse("<div id=root></div><div id=stage></div>");
        let mut doc = ScriptDocument::new(dom, Budget { operations: 1024, nodes: 1024, bytes: 4096 });
        let root = doc.element(doc.navigation(), "root").unwrap();
        let stage = doc.element(doc.navigation(), "stage").unwrap();
        let wrapper = doc.append_element(stage, "div").unwrap();
        for _ in 0..MAX_MOVED_NODES { doc.append_text(wrapper, "").unwrap(); }
        let before = doc.remaining();
        assert_eq!(doc.replace_children(root, &[wrapper]), Err(MutationError::BudgetExhausted));
        assert_eq!(doc.remaining(), before);
        assert_eq!(doc.document().nodes[wrapper.render_index()].parent, Some(stage.render_index()));
        assert!(doc.document().nodes[root.render_index()].children.is_empty());
    }


    #[test]
    fn selector_reads_real_connected_dom_in_document_order_and_class_affects_layout() {
        let markup = "<style>.marked{color:#ff7070}</style><main id=root></main><template><span id=dead class=marked>hidden</span></template><span class=marked id=other>Other</span>";
        let mut doc = ScriptDocument::new(parse(markup), Budget::DEFAULT);
        let nav = doc.navigation();
        let root = doc.query(nav, "#root").unwrap().unwrap();
        assert_eq!(doc.query(nav, "MAIN"), Ok(Some(root)));
        assert_eq!(doc.query(nav, "#dead"), Ok(None));
        let button = doc.append_element(root, "button").unwrap();
        doc.replace_text(button, "Marked").unwrap();
        let old = render(&doc);
        let old_hit = named_hit(&old, "Marked");
        assert_eq!(doc.click_rendered(&old, old_hit), Ok(button));
        doc.set_presentation_attribute(button, PresentationAttribute::Id, "пуск").unwrap();
        doc.set_presentation_attribute(button, PresentationAttribute::ClassName, "plain marked").unwrap();
        assert_eq!(doc.query(nav, "#пуск"), Ok(Some(button)));
        assert_eq!(doc.query(nav, ".marked"), Ok(Some(button)), "generated match precedes later static one");
        assert_eq!(doc.click_rendered(&old, old_hit), Err(MutationError::StaleLayout));
        let mut sheet = Stylesheet::new();
        for css in &doc.document().styles { sheet.parse(css); }
        let current = doc.layout_for_script(&sheet, &Cfg::pixels(), &mut PixelMeasure,
                                            &Url::parse("https://example.test/").unwrap(), 640, &|_| false, &[]);
        let marked = current.page().lines.iter().flat_map(|line| &line.frags)
            .find(|frag| frag.text == "Marked").unwrap();
        assert_eq!(marked.fg, crate::css::Rgb(255, 112, 112));
        assert_eq!(doc.click_rendered(&current, marked.kind), Ok(button));
        doc.set_presentation_attribute(button, PresentationAttribute::ClassName, "").unwrap();
        let other = doc.query(nav, "#other").unwrap().unwrap();
        assert_eq!(doc.query(nav, ".marked"), Ok(Some(other)));
        doc.set_text(nav, "root", "").unwrap();
        assert_eq!(doc.query(nav, "#пуск"), Ok(None));
        assert_eq!(doc.set_presentation_attribute(button, PresentationAttribute::Id, "late"), Err(MutationError::NoSuchElement));
    }

    #[test]
    fn selector_syntax_utf8_and_operation_limits_fail_closed() {
        let mut doc = ScriptDocument::new(parse("<div id=root></div>"), Budget {
            operations: 4, nodes: 1, bytes: 11,
        });
        let nav = doc.navigation();
        let root = doc.element(nav, "root").unwrap();
        let span = doc.append_element(root, "span").unwrap();
        assert_eq!(doc.set_presentation_attribute(root, PresentationAttribute::Id, "other"), Err(MutationError::NoSuchElement));
        assert_eq!(doc.set_presentation_attribute(span, PresentationAttribute::ClassName, "x\0"), Err(MutationError::InvalidInput));
        let too_wide = "é".repeat(MAX_ID_BYTES / 2 + 1);
        assert_eq!(doc.set_presentation_attribute(span, PresentationAttribute::Id, &too_wide), Err(MutationError::InvalidInput));
        for selector in ["", "#", ".", ".foo.bar", "#root .item", "[href]", "a", "div,span", "#1item", r".a\b"] {
            assert_eq!(doc.query(nav, selector), Err(MutationError::InvalidInput), "{selector}");
        }
        assert_eq!(doc.remaining(), Budget { operations: 3, nodes: 0, bytes: 7 });
        doc.set_presentation_attribute(span, PresentationAttribute::Id, "é").unwrap();
        doc.set_presentation_attribute(span, PresentationAttribute::Id, "é").unwrap();
        assert_eq!(doc.remaining(), Budget { operations: 2, nodes: 0, bytes: 3 });
        assert_eq!(doc.query(nav, "#é"), Ok(Some(span)));
        assert_eq!(doc.query(nav, ".missing"), Ok(None));
        assert_eq!(doc.query(nav, "#root"), Err(MutationError::BudgetExhausted));
        doc.replace_document(parse("<main id=root></main>")).unwrap();
        assert_eq!(doc.query(nav, "#root"), Err(MutationError::StaleNavigation));
        assert_eq!(doc.set_presentation_attribute(span, PresentationAttribute::Id, "late"), Err(MutationError::StaleNavigation));
    }

    #[test]
    fn selector_visit_cap_is_charged_but_early_match_in_wide_tree_is_allowed() {
        let mut doc = ScriptDocument::new(parse(&alloc::format!("<div id=first></div>{}<div id=last></div>",
                                  "<i></i>".repeat(MAX_QUERY_VISITS))), Budget { operations: 2, ..Budget::DEFAULT });
        let nav = doc.navigation();
        assert!(doc.query(nav, "#first").unwrap().is_some());
        assert_eq!(doc.remaining().operations, 1);
        assert_eq!(doc.query(nav, "#last"), Err(MutationError::BudgetExhausted));
        assert_eq!(doc.remaining().operations, 0);
    }

}
