fn main() -> anyhow::Result<()> {
    capring_mock_mcp::run_from_args(std::env::args_os())
}
