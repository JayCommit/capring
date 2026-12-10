use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::downstream::{read_bounded_line_bytes, MuxError};
use crate::protocol::{JsonRpcRequest, JsonRpcResponse, JSONRPC_VERSION};
use crate::router::MuxRouter;

const MAX_UPSTREAM_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Serves the upstream MCP JSON-RPC 2.0 protocol over process stdin/stdout.
pub async fn serve_stdio(router: &mut MuxRouter) -> Result<(), MuxError> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_io(router, stdin, stdout).await
}

/// Serves the upstream MCP JSON-RPC 2.0 protocol over arbitrary async reader/writer streams.
pub async fn serve_io<R, W>(
    router: &mut MuxRouter,
    mut reader: R,
    mut writer: W,
) -> Result<(), MuxError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut raw_buf = Vec::new();
    loop {
        let hit_eof = match read_bounded_line_bytes(
            &mut reader,
            &mut raw_buf,
            MAX_UPSTREAM_LINE_BYTES,
            "upstream",
        )
        .await
        {
            Ok(eof) => eof,
            Err(MuxError::PayloadTooLarge { limit, .. }) => {
                let resp = JsonRpcResponse::err(
                    Value::Null,
                    -32600,
                    format!("Invalid Request: payload exceeds {limit} byte limit"),
                    None,
                );
                write_response(&mut writer, &resp).await?;
                continue;
            }
            Err(err) => return Err(err),
        };
        if hit_eof {
            break;
        }

        let line = String::from_utf8_lossy(&raw_buf);
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(req) => req,
            Err(err) => {
                let resp =
                    JsonRpcResponse::err(Value::Null, -32700, format!("Parse error: {err}"), None);
                write_response(&mut writer, &resp).await?;
                continue;
            }
        };

        if req.jsonrpc != JSONRPC_VERSION {
            if let Some(id) = req.id {
                let resp = JsonRpcResponse::err(
                    id,
                    -32600,
                    format!(
                        "Invalid Request: unsupported jsonrpc version '{}'",
                        req.jsonrpc
                    ),
                    None,
                );
                write_response(&mut writer, &resp).await?;
            }
            continue;
        }

        // Notifications have no `id` and expect no JSON-RPC response.
        let Some(id) = req.id.clone() else {
            continue;
        };

        let resp = router
            .dispatch_rpc_request(id, &req.method, req.params)
            .await;
        write_response(&mut writer, &resp).await?;
    }

    Ok(())
}

async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &JsonRpcResponse,
) -> Result<(), MuxError> {
    let mut line = serde_json::to_string(resp).map_err(|source| MuxError::Json {
        server: "upstream".to_string(),
        source,
    })?;
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|source| MuxError::Io {
            server: "upstream".to_string(),
            source,
        })?;
    writer.flush().await.map_err(|source| MuxError::Io {
        server: "upstream".to_string(),
        source,
    })?;
    Ok(())
}
