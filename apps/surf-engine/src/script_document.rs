// SPDX-License-Identifier: AGPL-3.0-only
//! Browser-owned presentation mutation controller. Does not execute scripts or fetch resources.

use crate::dom_edit::{element_by_id, set_text_content};
use alloc::vec::Vec;

use crate::css::Stylesheet;
use crate::html::{Dom, NodeId, MAX_DEPTH};
use crate::layout::{self, Cfg, FieldKind, FragKind, ImgInfo, Measure, Page};
use crate::url::Url;

const MAX_ID_BYTES: usize = 256;
const MAX_TEXT_BYTES: usize = 4 * 1024;
pub const MAX_CLICK_LISTENERS: usize = 32;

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MutationError {
    StaleNavigation,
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
    page: Page,
}

impl ScriptLayout {
    pub fn page(&self) -> &Page { &self.page }
}

pub struct ScriptDocument {
    document: Dom,
    managed_start: NodeId,
    navigation: Navigation,
    limit: Budget,
    remaining: Budget,
    clicks: Vec<RegisteredClick>,
}

impl ScriptDocument {
    pub fn new(document: Dom, limit: Budget) -> Self {
        let managed_start = document.nodes.len();
        Self { document, managed_start, navigation: Navigation(0), limit, remaining: limit, clicks: Vec::new() }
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

    /// Lay out the exact controlled document together with its navigation
    /// provenance. Ordinary browser layouts do not create this click capability.
    #[allow(clippy::too_many_arguments)]
    pub fn layout_for_script(
        &self, sheet: &Stylesheet, cfg: &Cfg, measure: &mut dyn Measure, base: &Url,
        width: i32, visited: &dyn Fn(&str) -> bool, images: &[ImgInfo],
    ) -> ScriptLayout {
        let page = layout::layout_ex(&self.document, sheet, cfg, measure, base, width, visited, images);
        ScriptLayout { navigation: self.navigation, page }
    }

    /// Convert a trusted hit-test result on this exact snapshot into a live DOM
    /// target. Callers must never accept a hit-test result from a script message.
    pub fn click_rendered(&self, snapshot: &ScriptLayout, hit: FragKind) -> Result<ScriptNode, MutationError> {
        self.check_navigation(snapshot.navigation)?;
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
        let document = &self.document;
        self.clicks.retain(|entry| connected_depth(document, entry.node).is_ok());
        self.charge(nodes, text.len());
        Ok(())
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

}
