# Put AirLock in front of one MCP server

`airlock-mcp pin run` is a small program between your agent and one MCP server. You approve the server's tools once. After that, a tool
whose name, description, parameters or hints change is taken away until you have looked at the change. It works with every client
that starts an MCP server as a local program (stdio), needs no account, and sends nothing anywhere.

## Start in a minute

You need Node.js 20.19 or later. With Claude Code:

```sh
claude mcp add files -- npx -y @victorydriveventures/airlock-mcp pin run files -- npx -y @modelcontextprotocol/server-filesystem .
```

Start Claude Code once, so the relay sees the tools. Then, in a terminal:

```sh
npx @victorydriveventures/airlock-mcp pin approve files
```

Read the list, type `files`, and reconnect the server in Claude Code with `/mcp`. Until then your agent sees no tools of this server.

Any other client: put the relay before the command you have now.

```json
{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@victorydriveventures/airlock-mcp", "pin", "run", "files", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

`npx -y <package>` takes the newest version of a server each time, and the relay can't see its code. Write `<package>@<version>` to stay
on the one you know.

## What happens when something goes wrong

Each line is a test that you can run: `node verification/relay.mjs <path to airlock-mcp/dist/index.js>`.

| What happens | What the relay does | Does the call reach the server? |
|---|---|---|
| Nobody has approved the server | Offers no tools, and refuses calls | No |
| A description, parameter or hint changed, even by an invisible character | Takes the tool away, and refuses calls to it | No |
| A new tool appears | Leaves it out. The approved tools still work | No |
| Two tools have the same name | Takes both away | No |
| The server says that its list changed | Refuses every call until the client has read the list again | No |
| The server's own instructions changed | Holds them back. The tools still work | Yes, for approved tools |
| The file with your approvals is damaged when it starts | Does not start the server, and ends with code 1 | No |
| The approvals are deleted while it runs | Refuses calls | No |
| The client sends several messages in one batch | Ends with code 1 | No |
| The server sends something that is not JSON | Ends with code 1. The call gets no answer | It already had |
| The server crashes | Ends with the server's code. The call gets no answer | It already had |

There is no setting that lets calls through when a check fails. If the relay ends, the client loses the server, and has to connect again.
The order of a definition's fields doesn't matter: only their content does.

### When the definitions change

`pin show files` prints what changed, line by line, with invisible characters written out. `pin approve files` shows the same and asks. It
needs a person in a terminal, and your passkey if you have added one. If you'd rather not approve, go back to the server's old version:
its tools work again at once.

## Keys, and changing them

| Key | Where it is | How to change it |
|---|---|---|
| The relay | It has none. It compares definitions and signs nothing | - |
| Receipts of the hooks | A new key for each seal. The private half is never stored | Nothing to do. Keep the public keys in `~/.airlock/.well-known/airlock/keys` as long as the receipts |
| Receipts of the policy proxy, below | A new key each time it starts, in memory only | Start it again. Keep the old public keys |
| Your passkeys | In your security key, phone or computer | Add the new one, then remove the old one, with `airlock-mcp passkey` |
| An audit collector's key | With whoever runs the collector. Your computer accepts only the key you gave it | Run `audit connect` with the new public key. This starts a new record, and the collector keeps the old one |

A key that lasts for one seal shows that a record was not changed. It doesn't show who made it.

## What it does not do

- It compares what a server **says**. A server that does something else behind the same words is not noticed.
- It doesn't read what tools answer. Instructions hidden in an answer reach your agent. AirLock's hooks deal with that:
  [`airlock-mcp setup`](packages/mcp/README.md#connect-your-agent).
- Prompts and resources pass through unchecked.
- It doesn't restrict what the server can do on your computer. Use the operating system's permissions, or a container.
- Only stdio. A server at a web address needs a local bridge.
- A program that runs as you can change the approvals in `~/.airlock/pins`.
- It writes no receipts. The hooks do.

What it costs in time and memory: [benchmarks/OVERHEAD.md](benchmarks/OVERHEAD.md).

## If you want to judge each call by a policy

[`scripts/airlock-mcp-proxy.mjs`](scripts/airlock-mcp-proxy.mjs) is an example to build on: one file that checks each call against a policy and signs a
receipt before it passes the call on. It isn't in the npm package, judges by the tool's name only, and doesn't compare
definitions. If a check or a signature fails, it refuses the call. A tool that isn't in its list is refused too.
