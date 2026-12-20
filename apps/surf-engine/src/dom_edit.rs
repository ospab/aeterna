// SPDX-License-Identifier: AGPL-3.0-only
//! Narrow DOM operations for a browser-owned document. Text is never parsed as HTML.

use alloc::vec::Vec;
use crate::html::{Dom, NodeId, NodeKind};

/// Search connected nodes in document order; detached duplicate IDs do not match.
pub fn element_by_id(dom: &Dom, id: &str) -> Option<NodeId> {
    if id.is_empty() { return None; }
    let mut pending = alloc::vec![Dom::ROOT];
    while let Some(node) = pending.pop() {
        if dom.element(node).and_then(|e| e.attr("id")) == Some(id) {
            return Some(node);
        }
        pending.extend(dom.nodes[node].children.iter().rev().copied());
    }
    None
}

/// Replace an element's children by one literal text node, or none for empty text.
pub fn set_text_content(dom: &mut Dom, node: NodeId, text: &str) -> bool {
    if !matches!(dom.nodes.get(node).map(|n| &n.kind), Some(NodeKind::Element(_))) {
        return false;
    }
    let old: Vec<NodeId> = core::mem::take(&mut dom.nodes[node].children);
    for child in old {
        dom.nodes[child].parent = None;
    }
    dom.add_text(node, text);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::parse;

    #[test]
    fn text_replacement_disconnects_old_children_without_parsing_markup() {
        let mut dom = parse("<div id=root><b id=sub>old</b></div><i id=sub>next</i>");
        let root = element_by_id(&dom, "root").unwrap();
        let old = element_by_id(&dom, "sub").unwrap();
        assert!(set_text_content(&mut dom, root, "<b>literal</b>"));
        assert_eq!(dom.text_of(root), "<b>literal</b>");
        assert_eq!(dom.nodes[old].parent, None);
        assert_ne!(element_by_id(&dom, "sub"), Some(old));
        assert!(set_text_content(&mut dom, root, ""));
        assert!(dom.nodes[root].children.is_empty());
        assert!(!set_text_content(&mut dom, Dom::ROOT, "not an element"));
        assert!(!set_text_content(&mut dom, usize::MAX, "invalid node"));
    }
}
