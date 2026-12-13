# Use Claude Code through the LiteLLM proxy

Start the proxy on your machine, then point Claude Code at it:

```bash
litellm --config config.yaml
export ANTHROPIC_BASE_URL=http://0.0.0.0:4000
export ANTHROPIC_AUTH_TOKEN=$LITELLM_MASTER_KEY
claude
```

Requests now go through the proxy, which logs spend per team.
