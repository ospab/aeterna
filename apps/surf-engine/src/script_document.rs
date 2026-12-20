// SPDX-License-Identifier: AGPL-3.0-only
//! Browser-owned text mutation controller. Does not execute scripts or fetch resources.

use crate::dom_edit::{element_by_id, set_text_content};
use crate::html::Dom;

const MAX_ID_BYTES: usize = 256;
const MAX_TEXT_BYTES: usize = 4 * 1024;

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MutationError {
    StaleNavigation,
    InvalidInput,
    NoSuchElement,
    BudgetExhausted,
}

pub struct ScriptDocument {
    document: Dom,
    navigation: Navigation,
    limit: Budget,
    remaining: Budget,
}

impl ScriptDocument {
    pub fn new(document: Dom, limit: Budget) -> Self {
        Self { document, navigation: Navigation(0), limit, remaining: limit }
    }

    pub fn document(&self) -> &Dom { &self.document }

    pub fn navigation(&self) -> Navigation { self.navigation }

    pub fn remaining(&self) -> Budget { self.remaining }

    /// On exhaustion of generation IDs, leave the current document intact.
    pub fn replace_document(&mut self, document: Dom) -> Option<Navigation> {
        let next = Navigation(self.navigation.0.checked_add(1)?);
        self.document = document;
        self.navigation = next;
        self.remaining = self.limit;
        Some(next)
    }

    /// Apply one literal text update. Charge new allocations cumulatively: replaced
    /// nodes may remain in the DOM arena until the next navigation.
    pub fn set_text(
        &mut self, navigation: Navigation, id: &str, text: &str,
    ) -> Result<(), MutationError> {
        if navigation != self.navigation {
            return Err(MutationError::StaleNavigation);
        }
        if id.is_empty() || id.len() > MAX_ID_BYTES || text.len() > MAX_TEXT_BYTES {
            return Err(MutationError::InvalidInput);
        }
        let nodes = usize::from(!text.is_empty());
        if self.remaining.operations == 0 || nodes > self.remaining.nodes
            || text.len() > self.remaining.bytes
        {
            return Err(MutationError::BudgetExhausted);
        }
        let element = element_by_id(&self.document, id).ok_or(MutationError::NoSuchElement)?;
        if !set_text_content(&mut self.document, element, text) {
            return Err(MutationError::NoSuchElement);
        }
        self.remaining.operations -= 1;
        self.remaining.nodes -= nodes;
        self.remaining.bytes -= text.len();
        Ok(())
    }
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
}
