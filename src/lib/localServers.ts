// SPDX-License-Identifier: Apache-2.0
// Developer tools with an MCP server that runs on this computer. `airlock service add <id>` knows them like the services in
// services.json, but they are no service one signs in to, so the directory on the site leaves them out.
import type { Service } from './services'

const list = (names: string): string[] => names.split(' ')
const local = { category: 'Developer', logo: '', checked: '2026-12-27', tested: false, list: 'server', then: 'It works without an account.' }

export const LOCAL_SERVERS: readonly Service[] = [
  {
    ...local,
    id: 'opa',
    name: 'Open Policy Agent',
    blurb: 'Write, check and test Rego policies',
    ask: 'Check this policy and tell me which requests get past it.',
    at: 'npx -y @orygn/opa-mcp',
    docs: 'https://www.npmjs.com/package/@orygn/opa-mcp',
    connect: 'claude mcp add opa -- npx -y @orygn/opa-mcp',
    note: 'Evaluating a policy can open web addresses (http.send), so that stops after outside content. Checking and formatting do not.',
    tools: {
      // These read the policy as text. They evaluate nothing and write nothing.
      lookup: list('mcp_server_info opa_health opa_list_policies opa_status rego_capabilities rego_check rego_deps rego_describe_policy rego_format rego_generate_test_skeleton rego_infer_input_schema rego_inspect rego_lint rego_parse_ast rego_security_audit rego_suggest_fix'),
      // What is on the server may have been put there by others.
      outside: list('opa_get_data opa_get_policy'),
      change: list('conftest_test conftest_verify opa_bundle_build opa_bundle_sign opa_bundle_verify opa_compile_query opa_config opa_exec opa_patch_data opa_put_data opa_put_policy opa_query_decision rego_bench rego_check_schema rego_compile_query rego_coverage_gaps rego_eval rego_explain_decision rego_explain_undefined rego_fix rego_format_write rego_migrate_v1 rego_migrate_v2 rego_policy_diff rego_test rego_test_multiroot rego_verify'),
      // Publishing, deleting, and a download that also writes files.
      blocked: list('conftest_pull conftest_push opa_delete_data opa_delete_policy rego_playground_share'),
    },
  },
  {
    ...local,
    id: 'serena',
    name: 'Serena',
    blurb: 'Find and edit code by its symbols',
    ask: 'Where is this function used?',
    at: 'uvx --from git+https://github.com/oraios/serena serena start-mcp-server --context claude-code',
    docs: 'https://github.com/oraios/serena',
    connect: 'claude mcp add serena -- uvx --from git+https://github.com/oraios/serena serena start-mcp-server --context claude-code',
    note: 'Its main tool runs any Python code, like a shell. After outside content the agent can still read files with its own tools.',
    tools: { lookup: ['initial_instructions'], outside: [], change: ['activate_project', 'serena_repl'], blocked: [] },
  },
  {
    ...local,
    id: 'git',
    name: 'Git',
    blurb: 'Status, history, commits and branches',
    ask: 'What changed since yesterday?',
    at: 'uvx mcp-server-git',
    docs: 'https://github.com/modelcontextprotocol/servers/tree/main/src/git',
    connect: 'claude mcp add git -- uvx mcp-server-git',
    // Git runs programs that the settings of a repository name, also for `status`. In the shell AirLock looks at the repository first.
    note: 'After outside content all of it stops, because a prepared repository can start programs. The agent can then still run git status, git diff and git log in the shell, where AirLock checks the repository.',
    tools: { lookup: [], outside: [], change: list('git_add git_branch git_checkout git_commit git_create_branch git_diff git_diff_staged git_diff_summary git_diff_unstaged git_log git_merge git_remote git_reset git_show git_status'), blocked: [] },
  },
]
