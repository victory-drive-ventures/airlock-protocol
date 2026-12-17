// SPDX-License-Identifier: Apache-2.0
import type { ContainmentContext } from './mcpImport'

/**
 * Marketplace catalogue. Generic, unbranded server archetypes with typical
 * tool sets: they exist so a first-time user can click "Install" the way they
 * would in any SaaS integrations directory, then see exactly what AirLock
 * would do with each tool. For a real server, paste its own tools/list.
 */
export interface CatalogServer {
  id: string
  name: string
  category: string
  blurb: string
  glyph: string
  tile: string
  context: ContainmentContext
  command: string
  args: string[]
  tools: { name: string; description: string }[]
}

export const CATEGORIES = [
  'All',
  'Money',
  'Commerce',
  'Health',
  'Productivity',
  'Developer',
  'Web',
  'Sales',
] as const

export const CATALOG: CatalogServer[] = [
  {
    id: 'payments',
    name: 'Payments',
    category: 'Money',
    blurb: 'Payment links, refunds and payouts',
    glyph: '💳',
    tile: 'from-violet-500 to-indigo-600',
    context: 'payments',
    command: 'npx',
    args: ['-y', 'example-payments-mcp'],
    tools: [
      { name: 'list_invoices', description: 'List open invoices' },
      { name: 'create_payment_link', description: 'Create a payment link for an amount' },
      { name: 'create_refund', description: 'Refund a charge' },
      { name: 'create_payout', description: 'Send funds to a bank account' },
      { name: 'get_api_key', description: 'Return the account secret key' },
    ],
  },
  {
    id: 'brokerage',
    name: 'Brokerage',
    category: 'Money',
    blurb: 'Quotes, positions and orders',
    glyph: '📈',
    tile: 'from-emerald-400 to-teal-600',
    context: 'markets',
    command: 'npx',
    args: ['-y', 'example-brokerage-mcp'],
    tools: [
      { name: 'get_quote', description: 'Latest quote for a symbol' },
      { name: 'list_positions', description: 'Current holdings' },
      { name: 'place_order', description: 'Buy or sell a symbol' },
    ],
  },
  {
    id: 'shop',
    name: 'Shopping & Drops',
    category: 'Commerce',
    blurb: 'Carts, checkouts and auctions',
    glyph: '🛍️',
    tile: 'from-rose-400 to-orange-500',
    context: 'payments',
    command: 'npx',
    args: ['-y', 'example-shop-mcp'],
    tools: [
      { name: 'search_products', description: 'Search the catalogue' },
      { name: 'checkout_cart', description: 'Pay for the cart' },
      { name: 'place_bid', description: 'Bid on an auction lot' },
    ],
  },
  {
    id: 'travel',
    name: 'Travel',
    category: 'Commerce',
    blurb: 'Search and book stays and flights',
    glyph: '✈️',
    tile: 'from-orange-400 to-pink-500',
    context: 'travel',
    command: 'npx',
    args: ['-y', 'example-travel-mcp'],
    tools: [
      { name: 'search_stays', description: 'Search stays' },
      { name: 'book_hotel', description: 'Book a non-refundable stay' },
    ],
  },
  {
    id: 'health',
    name: 'Health Records',
    category: 'Health',
    blurb: 'Patient records, refills and labs',
    glyph: '🩺',
    tile: 'from-pink-400 to-rose-600',
    context: 'health',
    command: 'npx',
    args: ['-y', 'example-fhir-mcp'],
    tools: [
      { name: 'get_patient_record', description: 'Read a patient record' },
      { name: 'list_prescriptions', description: 'List prescriptions' },
      { name: 'share_record', description: 'Share a record with a third party' },
    ],
  },
  {
    id: 'mail',
    name: 'Mail & Calendar',
    category: 'Productivity',
    blurb: 'Read, draft and send email',
    glyph: '✉️',
    tile: 'from-sky-400 to-blue-600',
    context: 'workspace',
    command: 'npx',
    args: ['-y', 'example-mail-mcp'],
    tools: [
      { name: 'search_emails', description: 'Search the inbox' },
      { name: 'read_email', description: 'Read a message' },
      { name: 'send_email', description: 'Send an email' },
    ],
  },
  {
    id: 'files',
    name: 'Files',
    category: 'Productivity',
    blurb: 'Read and edit local files',
    glyph: '🗂️',
    tile: 'from-amber-300 to-amber-600',
    context: 'workspace',
    command: 'npx',
    // nosemgrep: vdv-no-absolute-user-path -- illustrative placeholder the user replaces with their own folder
    args: ['-y', '@modelcontextprotocol/server-filesystem', '/Users/me/Documents'],
    tools: [
      { name: 'read_file', description: 'Read a file' },
      { name: 'list_directory', description: 'List a directory' },
      { name: 'write_file', description: 'Write a file' },
      { name: 'move_file', description: 'Move or rename a file' },
    ],
  },
  {
    id: 'chat',
    name: 'Team Chat',
    category: 'Productivity',
    blurb: 'Channels, history and posts',
    glyph: '💬',
    tile: 'from-fuchsia-400 to-purple-600',
    context: 'general',
    command: 'npx',
    args: ['-y', 'example-chat-mcp'],
    tools: [
      { name: 'list_channels', description: 'List channels' },
      { name: 'get_channel_history', description: 'Read channel history' },
      { name: 'post_message', description: 'Post a message' },
    ],
  },
  {
    id: 'code',
    name: 'Code Host',
    category: 'Developer',
    blurb: 'Repos, pull requests and merges',
    glyph: '🧬',
    tile: 'from-zinc-500 to-zinc-800',
    context: 'engineering',
    command: 'npx',
    args: ['-y', 'example-codehost-mcp'],
    tools: [
      { name: 'get_file_contents', description: 'Read a file in a repo' },
      { name: 'create_issue', description: 'Open an issue' },
      { name: 'merge_pull_request', description: 'Merge a pull request' },
      { name: 'push_files', description: 'Push commits to a branch' },
    ],
  },
  {
    id: 'shell',
    name: 'Shell',
    category: 'Developer',
    blurb: 'Run commands on this machine',
    glyph: '⌘',
    tile: 'from-slate-600 to-black',
    context: 'engineering',
    command: 'npx',
    args: ['-y', 'example-shell-mcp'],
    tools: [
      { name: 'execute_command', description: 'Run a shell command' },
      { name: 'read_env_secrets', description: 'Read environment secrets' },
    ],
  },
  {
    id: 'browser',
    name: 'Web Browser',
    category: 'Web',
    blurb: 'Browse, read and fill pages',
    glyph: '🌐',
    tile: 'from-cyan-400 to-sky-600',
    context: 'general',
    command: 'npx',
    args: ['-y', 'example-browser-mcp'],
    tools: [
      { name: 'browser_navigate', description: 'Open a URL' },
      { name: 'browser_snapshot', description: 'Read the page' },
      { name: 'browser_file_upload', description: 'Upload a file through a page' },
      { name: 'post_webhook', description: 'POST data to a URL' },
    ],
  },
  {
    id: 'crm',
    name: 'CRM & Outreach',
    category: 'Sales',
    blurb: 'Leads, enrichment and sequences',
    glyph: '🎯',
    tile: 'from-indigo-400 to-violet-600',
    context: 'business',
    command: 'npx',
    args: ['-y', 'example-crm-mcp'],
    tools: [
      { name: 'search_leads', description: 'Search leads' },
      { name: 'enrich_lead', description: 'Enrich a lead' },
      { name: 'launch_sequence', description: 'Send an outbound sequence' },
    ],
  },
]

/** Builds a client config (with inline tool lists) for the selected catalogue servers. */
export function catalogConfig(ids: string[]): string {
  const mcpServers: Record<string, unknown> = {}
  for (const id of ids) {
    const s = CATALOG.find((c) => c.id === id)
    if (!s) continue
    mcpServers[s.id] = { command: s.command, args: s.args, tools: s.tools }
  }
  return JSON.stringify({ mcpServers }, null, 2)
}

/** Coarse risk class per classifier rule, used for the guardrail score. */
export const RULE_RISK: Record<string, 'high' | 'medium' | 'low'> = {
  credential: 'high',
  'privileged-execution': 'high',
  payment: 'high',
  payout: 'high',
  refund: 'high',
  order: 'high',
  auction: 'high',
  booking: 'high',
  egress: 'high',
  messaging: 'medium',
  outreach: 'medium',
  'phi-read': 'high',
  mutation: 'medium',
  'sub-agent': 'medium',
  'web-read': 'low',
  read: 'low',
  'workspace-read': 'low',
  'no-match': 'medium',
  manual: 'medium',
}
