//! MCP Tool - wraps MCP server tools for jcode's tool system

use super::manager::McpManager;
use super::protocol::{ContentBlock, McpToolDef};
use anyhow::Result;
use async_trait::async_trait;
use jcode_tool_core::{Tool, ToolContext};
use jcode_tool_types::ToolOutput;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::RwLock;

/// A tool that proxies to an MCP server
pub struct McpTool {
    server_name: String,
    tool_def: McpToolDef,
    manager: Arc<RwLock<McpManager>>,
}

impl McpTool {
    pub fn new(
        server_name: String,
        tool_def: McpToolDef,
        manager: Arc<RwLock<McpManager>>,
    ) -> Self {
        Self {
            server_name,
            tool_def,
            manager,
        }
    }
}

#[async_trait]
impl Tool for McpTool {
    fn name(&self) -> &str {
        // This will be overridden in registration with prefixed name
        &self.tool_def.name
    }

    fn description(&self) -> &str {
        self.tool_def.description.as_deref().unwrap_or("MCP tool")
    }

    fn parameters_schema(&self) -> Value {
        self.tool_def.input_schema.clone()
    }

    async fn execute(&self, input: Value, _ctx: ToolContext) -> Result<ToolOutput> {
        let mut input = if input.is_null() {
            Value::Object(serde_json::Map::new())
        } else {
            input
        };
        // `intent` is a jcode-injected display-only parameter (see
        // ensure_intent_in_schema). Strip it before forwarding unless the
        // MCP server's own schema declares an `intent` property.
        let server_declares_intent = self
            .tool_def
            .input_schema
            .get("properties")
            .and_then(|p| p.as_object())
            .is_some_and(|p| p.contains_key("intent"));
        if !server_declares_intent && let Some(object) = input.as_object_mut() {
            object.remove("intent");
        }
        let manager = self.manager.read().await;
        let result = manager
            .call_tool(&self.server_name, &self.tool_def.name, input)
            .await?;

        // Convert MCP content blocks to output string
        let mut output_parts = Vec::new();
        for block in result.content {
            match block {
                ContentBlock::Text { text } => {
                    output_parts.push(text);
                }
                ContentBlock::Image { data, mime_type } => {
                    output_parts.push(format!("[Image: {} ({} bytes)]", mime_type, data.len()));
                }
                ContentBlock::Resource { resource } => {
                    if let Some(text) = resource.text {
                        output_parts.push(text);
                    } else if let Some(blob) = resource.blob {
                        output_parts.push(format!(
                            "[Resource: {} ({} bytes)]",
                            resource.uri,
                            blob.len()
                        ));
                    } else {
                        output_parts.push(format!("[Resource: {}]", resource.uri));
                    }
                }
            }
        }

        let output = output_parts.join("\n");
        let title = format!("mcp:{}:{}", self.server_name, self.tool_def.name);

        if result.is_error {
            Ok(ToolOutput::new(format!("Error: {}", output)).with_title(title))
        } else {
            Ok(ToolOutput::new(output).with_title(title))
        }
    }
}

pub fn dispatch_name(server_name: &str, tool_name: &str) -> String {
    format!("mcp__{}__{}", server_name, tool_name).replace('-', "_")
}

/// Warn when two distinct remote tools map to the same dispatch name.
///
/// `dispatch_name` normalizes `-` to `_`, so `query-docs` and `query_docs`
/// (or servers `a-b` and `a_b`) collapse to one key. The registry stores tools
/// in a map, so the second registration silently replaces the first and one
/// tool becomes unreachable while still being listed by `mcp list`. Renaming
/// here would break the mapping back to the server's real tool name, so the
/// collision is surfaced rather than resolved.
fn warn_on_dispatch_collisions(tools: &[(String, Arc<dyn Tool>)]) {
    let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for (name, _) in tools {
        *seen.entry(name.as_str()).or_default() += 1;
    }
    for (name, count) in seen {
        if count > 1 {
            crate::logging::warn(&format!(
                "MCP dispatch name collision: {count} tools map to '{name}' after \
                 hyphen normalization; only the last one registered will be callable. \
                 Rename the conflicting tools or servers to differ by more than -/_."
            ));
        }
    }
}

/// Create tools from an MCP manager
pub async fn create_mcp_tools(manager: Arc<RwLock<McpManager>>) -> Vec<(String, Arc<dyn Tool>)> {
    let mgr = manager.read().await;
    let all_tools = mgr.all_tools().await;
    drop(mgr);

    let mut tools = Vec::new();
    for (server_name, tool_def) in all_tools {
        let prefixed_name = dispatch_name(&server_name, &tool_def.name);
        let mcp_tool = McpTool::new(server_name, tool_def, Arc::clone(&manager));
        tools.push((prefixed_name, Arc::new(mcp_tool) as Arc<dyn Tool>));
    }
    warn_on_dispatch_collisions(&tools);
    tools
}

/// Build proxy tools for a single server from cached schemas, without requiring
/// a live connection. Used to advertise a server's tools immediately at spawn
/// (the proxy connects on first call). The returned tools are functionally
/// identical to live ones; only their definitions come from the disk cache.
pub fn create_mcp_tools_from_cached(
    server_name: &str,
    tool_defs: &[McpToolDef],
    manager: Arc<RwLock<McpManager>>,
) -> Vec<(String, Arc<dyn Tool>)> {
    tool_defs
        .iter()
        .map(|tool_def| {
            let prefixed_name = dispatch_name(server_name, &tool_def.name);
            let mcp_tool = McpTool::new(
                server_name.to_string(),
                tool_def.clone(),
                Arc::clone(&manager),
            );
            (prefixed_name, Arc::new(mcp_tool) as Arc<dyn Tool>)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::dispatch_name;

    #[test]
    fn hyphenated_mcp_names_are_safe_for_the_standard_dispatcher() {
        assert_eq!(
            dispatch_name("context7", "resolve-library-id"),
            "mcp__context7__resolve_library_id"
        );
        assert_eq!(
            dispatch_name("hyphenated-server", "query-docs"),
            "mcp__hyphenated_server__query_docs"
        );
    }

    /// The server-prefix form used by callers that scan the registry by
    /// prefix. It must normalize the server segment the same way, or a
    /// prefix scan will not match the names actually registered.
    #[test]
    fn the_empty_tool_form_yields_the_registered_server_prefix() {
        assert_eq!(dispatch_name("my-server", ""), "mcp__my_server__");
        assert!(
            dispatch_name("my-server", "some-tool").starts_with(&dispatch_name("my-server", ""))
        );
    }

    /// Normalization maps two distinct remote names onto one dispatch name.
    /// The registry is a map, so one tool would silently win; this detects
    /// the case so it can be reported instead of losing a tool quietly.
    #[test]
    fn colliding_dispatch_names_are_detected() {
        // Same server, tool names differing only by the separator.
        assert_eq!(
            dispatch_name("srv", "query-docs"),
            dispatch_name("srv", "query_docs")
        );
        // Different servers that collapse to the same segment.
        assert_eq!(dispatch_name("a-b", "t"), dispatch_name("a_b", "t"));
        // Names that differ by more than -/_ must stay distinct.
        assert_ne!(
            dispatch_name("srv", "query-docs"),
            dispatch_name("srv", "query-doc")
        );
    }
}
