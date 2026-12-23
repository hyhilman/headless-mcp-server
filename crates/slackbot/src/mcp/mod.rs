//! MCP server: protocol handling and the session. `jsonrpc` and `protocol`
//! are copied from mcp-cli.

#[allow(dead_code)] // complete JSON-RPC 2.0 types; not every helper is used
pub mod jsonrpc;
#[allow(dead_code)] // client capabilities are parsed but not used yet
pub mod protocol;
pub mod session;

pub use session::McpSession;
