// ============================================================================
//  Universal NFT Mint Bot — single file
//  Telegram-controlled, fast (arm -> fire), any EVM chain.
//  Configure via environment variables (see the sample .env / host dashboard).
// ============================================================================
import 'dotenv/config';
import { Bot, InlineKeyboard } from 'grammy';
import {
  createPublicClient,
  http,
  defineChain,
  encodeFunctionData,
  getAddress,
  parseEther,
  parseGwei,
  parseAbiItem,
  toHex,
  formatEther,
  formatGwei,
  type Abi,
  type AbiFunction,
  type Address,
  type Hex,
  type PrivateKeyAccount,
} from 'viem';
import { privateKeyToAccount, generatePrivateKey, mnemonicToAccount } from 'viem/accounts';
import { existsSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { scryptSync, randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';

// ---------------------------------------------------------------------------
// CONFIG
// ---------------------------------------------------------------------------
function req(key: string): string {
  const v = process.env[key];
  if (!v) throw new Error(`Missing required env var: ${key}`);
  return v;
}

const TELEGRAM_BOT_TOKEN = req('TELEGRAM_BOT_TOKEN');
const AUTHORIZED_USER_IDS = req('AUTHORIZED_USER_IDS')
  .split(',').map((s) => Number(s.trim())).filter((n) => Number.isFinite(n));

const CHAIN_ID = Number(process.env.CHAIN_ID ?? 1);
const RPC_URLS = req('RPC_URLS').split(',').map((s) => s.trim()).filter(Boolean);
const chain = defineChain({
  id: CHAIN_ID,
  name: process.env.CHAIN_NAME ?? `chain-${CHAIN_ID}`,
  nativeCurrency: { name: 'Ether', symbol: process.env.CURRENCY_SYMBOL ?? 'ETH', decimals: 18 },
  rpcUrls: { default: { http: RPC_URLS } },
});

const SEED_PRIVATE_KEYS = (process.env.PRIVATE_KEYS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
const WALLET_PASSWORD = process.env.WALLET_PASSWORD ?? '';
const DEFAULT_PRIORITY_GWEI = Number(process.env.DEFAULT_PRIORITY_GWEI ?? 3);
const GAS_LIMIT = process.env.GAS_LIMIT ? BigInt(process.env.GAS_LIMIT) : undefined;
const ETHERSCAN_API_KEY = process.env.ETHERSCAN_API_KEY ?? '';
// Blockscout-style explorer API base (e.g. https://<host>/api). Needed for chains not on Etherscan.
const EXPLORER_API_URL = process.env.EXPLORER_API_URL ?? '';

// shared read clients (raw txs are raced across all of them)
const clients = RPC_URLS.map((url) => createPublicClient({ chain, transport: http(url, { timeout: 8_000 }) }));
const primary = clients[0];

// ---------------------------------------------------------------------------
// WALLET STORE (create / import, optional AES-256-GCM encrypted keystore)
// ---------------------------------------------------------------------------
const WALLET_FILE = `${process.cwd()}/.wallets.json`;
interface StoredKey { label: string; privateKey: Hex }
let wKeys: StoredKey[] = [];
let wAccounts: { label: string; account: PrivateKeyAccount }[] = [];

function rebuildWallets() {
  wAccounts = wKeys.map((k) => ({ label: k.label, account: privateKeyToAccount(k.privateKey) }));
}
function encryptKeystore(plain: string): string {
  const salt = randomBytes(16), iv = randomBytes(12);
  const key = scryptSync(WALLET_PASSWORD, salt, 32);
  const c = createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return JSON.stringify({ enc: true, salt: salt.toString('hex'), iv: iv.toString('hex'), tag: c.getAuthTag().toString('hex'), data: data.toString('hex') });
}
function parseKeystore(raw: string): StoredKey[] {
  const o = JSON.parse(raw);
  if (!o.enc) return (o.keys ?? []) as StoredKey[];
  if (!WALLET_PASSWORD) throw new Error('keystore is encrypted but WALLET_PASSWORD is not set');
  const key = scryptSync(WALLET_PASSWORD, Buffer.from(o.salt, 'hex'), 32);
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(o.iv, 'hex'));
  d.setAuthTag(Buffer.from(o.tag, 'hex'));
  return JSON.parse(Buffer.concat([d.update(Buffer.from(o.data, 'hex')), d.final()]).toString('utf8')) as StoredKey[];
}
function persistWallets() {
  writeFileSync(WALLET_FILE, WALLET_PASSWORD ? encryptKeystore(JSON.stringify(wKeys)) : JSON.stringify({ enc: false, keys: wKeys }, null, 2));
  try { chmodSync(WALLET_FILE, 0o600); } catch { /* best effort */ }
}
function initWallets() {
  if (existsSync(WALLET_FILE)) wKeys = parseKeystore(readFileSync(WALLET_FILE, 'utf8'));
  else if (SEED_PRIVATE_KEYS.length) {
    wKeys = SEED_PRIVATE_KEYS.map((pk, i) => ({ label: `w${i + 1}`, privateKey: (pk.startsWith('0x') ? pk : `0x${pk}`) as Hex }));
    persistWallets();
  }
  rebuildWallets();
}
const walletCount = () => wKeys.length;
const walletAccounts = () => wAccounts;
function firstWallet(): PrivateKeyAccount {
  if (!wAccounts.length) throw new Error('no wallet loaded — use /new or /import first');
  return wAccounts[0].account;
}
const walletList = () => wAccounts.map((a) => ({ label: a.label, address: a.account.address }));
function addPrivateKey(pk: string, label?: string): Address {
  const hex = (pk.startsWith('0x') ? pk : `0x${pk}`) as Hex;
  const acct = privateKeyToAccount(hex);
  wKeys.push({ label: label ?? `w${wKeys.length + 1}`, privateKey: hex });
  persistWallets(); rebuildWallets();
  return acct.address;
}
function createWallet(): { address: Address; privateKey: Hex } {
  const privateKey = generatePrivateKey();
  return { address: addPrivateKey(privateKey), privateKey };
}
function importMnemonic(phrase: string, num = 1): Address[] {
  const out: Address[] = [];
  for (let i = 0; i < num; i++) {
    const hd = mnemonicToAccount(phrase.trim(), { addressIndex: i });
    const pk = hd.getHdKey().privateKey;
    if (!pk) throw new Error('could not derive private key from mnemonic');
    out.push(addPrivateKey(toHex(pk)));
  }
  return out;
}
function removeWallet(q: string): boolean {
  const t = q.toLowerCase(), before = wKeys.length;
  wKeys = wKeys.filter((k) => {
    const a = privateKeyToAccount(k.privateKey).address.toLowerCase();
    return k.label.toLowerCase() !== t && a !== t;
  });
  if (wKeys.length === before) return false;
  persistWallets(); rebuildWallets();
  return true;
}
const walletsEncrypted = Boolean(WALLET_PASSWORD);

// ---------------------------------------------------------------------------
// TARGET STORE (what to mint: clone / func / raw / resolved)
// ---------------------------------------------------------------------------
const TARGET_FILE = `${process.cwd()}/.target.json`;
interface Target { to: Address; value: bigint; data: Hex; note: string }
let currentTarget: Target | null = loadTarget();

function loadTarget(): Target | null {
  try {
    if (!existsSync(TARGET_FILE)) return null;
    const r = JSON.parse(readFileSync(TARGET_FILE, 'utf8'));
    return { to: r.to, value: BigInt(r.value), data: r.data, note: r.note };
  } catch { return null; }
}
function commitTarget(t: Target): Target {
  currentTarget = t;
  writeFileSync(TARGET_FILE, JSON.stringify({ ...t, value: t.value.toString() }, null, 2));
  return t;
}
const getTarget = () => currentTarget;
function requireTarget(): Target {
  if (!currentTarget) throw new Error('no target set — use /clone, /func, /link, or /target + /data first');
  return currentTarget;
}
function setFromTx(tx: { to: Address | null; input: Hex; value: bigint }, ref: string): Target {
  if (!tx.to) throw new Error('reference tx has no `to` (contract creation?) — cannot clone');
  return commitTarget({ to: getAddress(tx.to), value: tx.value, data: tx.input, note: `clone ${ref.slice(0, 10)}…` });
}
function setRaw(to: string, valueEth: string, data: string): Target {
  const hex = (data.startsWith('0x') ? data : `0x${data}`) as Hex;
  return commitTarget({ to: getAddress(to), value: parseEther(valueEth), data: hex, note: 'raw calldata' });
}
function setFromSignature(to: string, valueEth: string, signature: string, rawArgs: string[]): Target {
  const item = parseAbiItem(signature.startsWith('function ') ? signature : `function ${signature}`) as AbiFunction;
  if (rawArgs.length !== item.inputs.length) throw new Error(`${item.name} expects ${item.inputs.length} arg(s), got ${rawArgs.length}`);
  const args = item.inputs.map((inp, i) => coerce(inp.type, rawArgs[i]));
  const data = encodeFunctionData({ abi: [item] as Abi, functionName: item.name, args });
  return commitTarget({ to: getAddress(to), value: parseEther(valueEth), data, note: `${item.name}(…)` });
}
function coerce(type: string, raw: string): unknown {
  if (type.endsWith('[]')) { const base = type.slice(0, -2); return (JSON.parse(raw) as unknown[]).map((v) => coerceScalar(base, v)); }
  return coerceScalar(type, raw);
}
function coerceScalar(type: string, v: unknown): unknown {
  if (type.startsWith('uint') || type.startsWith('int')) return BigInt(v as string);
  if (type === 'bool') return v === true || v === 'true';
  return v;
}

// ---------------------------------------------------------------------------
// RESOLVER (/link: contract -> ABI -> mint fn -> price -> encoded target)
// ---------------------------------------------------------------------------
const CHAIN_SLUGS: Record<string, number> = {
  ethereum: 1, eth: 1, mainnet: 1, base: 8453, arbitrum: 42161, arb: 42161,
  optimism: 10, op: 10, polygon: 137, matic: 137, zora: 7777777, blast: 81457, sepolia: 11155111,
};
function parseMintUrl(url: string): { address: Address | null; chainId: number | null; tokenId: string | null } {
  let chainId: number | null = null;
  const lower = url.toLowerCase();
  for (const [slug, id] of Object.entries(CHAIN_SLUGS)) {
    if (new RegExp(`(?:^|[/:?&=.])${slug}(?:$|[/:?&=.])`).test(lower)) { chainId = id; break; }
  }
  const m = url.match(/0x[0-9a-fA-F]{40}/);
  const address = m ? getAddress(m[0]) : null;
  let tokenId: string | null = null;
  if (address) { const t = url.slice(url.indexOf(m![0]) + 42).match(/[/:](\d+)/); if (t) tokenId = t[1]; }
  return { address, chainId, tokenId };
}
async function explorerSource(chainId: number, address: string) {
  const url = EXPLORER_API_URL
    ? `${EXPLORER_API_URL}?module=contract&action=getsourcecode&address=${address}`
    : `https://api.etherscan.io/v2/api?chainid=${chainId}&module=contract&action=getsourcecode&address=${address}&apikey=${ETHERSCAN_API_KEY}`;
  const res = await fetch(url);
  const json = (await res.json()) as { status: string; result?: Array<Record<string, string>> };
  return json.result?.[0] ?? null;
}
async function fetchAbi(chainId: number, address: string): Promise<Abi | null> {
  const src = await explorerSource(chainId, address);
  if (!src) return null;
  let abiStr = src.ABI;
  if (src.Proxy === '1' && /^0x[0-9a-fA-F]{40}$/.test(src.Implementation ?? '')) {
    const impl = await explorerSource(chainId, src.Implementation);
    if (impl?.ABI?.startsWith('[')) abiStr = impl.ABI;
  }
  if (!abiStr || !abiStr.startsWith('[')) return null;
  return JSON.parse(abiStr) as Abi;
}
const MINT_NAMES = /^(mint|publicmint|mintpublic|publicsalemint|presalemint|whitelistmint|allowlistmint|purchase|claim|mintnft|mintto)$/i;
const PRICE_GETTERS = ['mintPrice', 'price', 'cost', 'publicPrice', 'PRICE', 'salePrice', 'getPrice', 'tokenPrice', 'MINT_PRICE', 'publicSalePrice'];
const isFn = (x: unknown): x is AbiFunction => !!x && (x as AbiFunction).type === 'function';
function pickMintFn(abi: Abi): { fn: AbiFunction | null; warnings: string[] } {
  const warnings: string[] = [];
  const fns = abi.filter(isFn).filter((f) => MINT_NAMES.test(f.name));
  if (fns.length === 0) return { fn: null, warnings };
  const acceptable = (f: AbiFunction) => f.inputs.every((i) => /^uint\d*$/.test(i.type) || i.type === 'address');
  const hasProof = (f: AbiFunction) => f.inputs.some((i) => i.type.includes('[]') || i.type === 'bytes');
  const candidates = fns.filter((f) => !hasProof(f) && acceptable(f)).sort((a, b) => {
    const pay = (f: AbiFunction) => (f.stateMutability === 'payable' ? 0 : 1);
    return pay(a) - pay(b) || a.inputs.length - b.inputs.length;
  });
  if (candidates.length === 0) { warnings.push('mint functions found but they need a proof/extra data — likely allowlist. Use /func or /clone.'); return { fn: null, warnings }; }
  if (candidates.length > 1) warnings.push(`multiple mint fns; picked ${candidates[0].name}(${candidates[0].inputs.map((i) => i.type).join(',')}).`);
  return { fn: candidates[0], warnings };
}
async function readPrice(address: Address, abi: Abi): Promise<bigint | null> {
  const avail = new Set(abi.filter(isFn).filter((f) => f.inputs.length === 0).map((f) => f.name));
  for (const name of PRICE_GETTERS) {
    if (!avail.has(name)) continue;
    try { const v = await primary.readContract({ address, abi, functionName: name }); if (typeof v === 'bigint') return v; } catch { /* next */ }
  }
  return null;
}
async function resolveMint(opts: { address: Address; chainId: number; recipient: Address; qty: number; priceOverrideEth?: string }) {
  const { address, chainId, recipient, qty, priceOverrideEth } = opts;
  const warnings: string[] = [];
  const abi = await fetchAbi(chainId, address);
  if (!abi) throw new Error('could not fetch a verified ABI (unverified contract?). Use /clone <txhash> or /func instead.');
  const { fn, warnings: w1 } = pickMintFn(abi);
  warnings.push(...w1);
  if (!fn) throw new Error(warnings.join(' ') || 'no public mint function found. Use /clone or /func.');
  const args = fn.inputs.map((inp) => {
    if (/^uint\d*$/.test(inp.type)) return BigInt(qty);
    if (inp.type === 'address') { warnings.push('mint takes a recipient address — multi-wallet firing all mints to the first wallet.'); return recipient; }
    throw new Error(`unsupported arg type ${inp.type} — use /func or /clone`);
  });
  const data = encodeFunctionData({ abi: [fn] as Abi, functionName: fn.name, args });
  let value = 0n;
  if (priceOverrideEth !== undefined) value = parseEther(priceOverrideEth) * BigInt(qty);
  else { const unit = await readPrice(address, abi); if (unit !== null) value = unit * BigInt(qty); else if (fn.stateMutability === 'payable') warnings.push('could not read price on-chain — value set to 0. Re-run: /link <url> <qty> <priceEth>'); }
  return { to: address, value, data, note: `link ${fn.name}(${fn.inputs.map((i) => i.type).join(',')}) x${qty}`, warnings };
}

// ---------------------------------------------------------------------------
// MINTER (arm -> fire)
// ---------------------------------------------------------------------------
const FALLBACK_GAS = 350_000n;
interface ArmedTx { label: string; address: Address; serialized: Hex; nonce: number }
async function feeParams(priorityOverrideGwei?: number) {
  const block = await primary.getBlock({ blockTag: 'latest' });
  const baseFee = block.baseFeePerGas ?? parseGwei('1');
  const maxPriorityFeePerGas = parseGwei(String(priorityOverrideGwei ?? DEFAULT_PRIORITY_GWEI));
  return { maxFeePerGas: baseFee * 2n + maxPriorityFeePerGas, maxPriorityFeePerGas };
}
async function getReferenceTx(hash: Hex) {
  const tx = await primary.getTransaction({ hash });
  return { to: tx.to, input: tx.input, value: tx.value };
}
async function arm(copies: number, priorityOverrideGwei?: number) {
  const t = requireTarget();
  const accounts = walletAccounts();
  if (!accounts.length) throw new Error('no wallet loaded — use /new or /import first');
  const { maxFeePerGas, maxPriorityFeePerGas } = await feeParams(priorityOverrideGwei);
  let gas = GAS_LIMIT ?? FALLBACK_GAS;
  if (!GAS_LIMIT) {
    try { gas = ((await primary.estimateGas({ account: accounts[0].account.address, to: t.to, data: t.data, value: t.value })) * 12n) / 10n; }
    catch { gas = FALLBACK_GAS; }
  }
  const txs: ArmedTx[] = [];
  await Promise.all(accounts.map(async ({ label, account }) => {
    const baseNonce = await primary.getTransactionCount({ address: account.address, blockTag: 'pending' });
    for (let i = 0; i < copies; i++) {
      const serialized = await account.signTransaction({ type: 'eip1559', chainId: CHAIN_ID, nonce: baseNonce + i, to: t.to, value: t.value, data: t.data, gas, maxFeePerGas, maxPriorityFeePerGas });
      txs.push({ label: copies > 1 ? `${label}#${i + 1}` : label, address: account.address, serialized, nonce: baseNonce + i });
    }
  }));
  return { txs, maxFeePerGas, maxPriorityFeePerGas, gas, copies };
}
const broadcast = (serialized: Hex) => Promise.any(clients.map((c) => c.sendRawTransaction({ serializedTransaction: serialized })));
interface FireResult { label: string; hash?: Hex; error?: string }
async function fire(txs: ArmedTx[]): Promise<FireResult[]> {
  return Promise.all(txs.map(async (a) => {
    try { return { label: a.label, hash: await broadcast(a.serialized) }; }
    catch (e: unknown) { const err = e as { shortMessage?: string; message?: string }; return { label: a.label, error: err.shortMessage ?? err.message ?? String(e) }; }
  }));
}
async function statusReport() {
  const accounts = walletAccounts();
  const block = await primary.getBlock({ blockTag: 'latest' });
  const rows = await Promise.all(accounts.map(async ({ label, account }) => {
    const [balance, nonce] = await Promise.all([
      primary.getBalance({ address: account.address }),
      primary.getTransactionCount({ address: account.address, blockTag: 'pending' }),
    ]);
    return { label, address: account.address, balance, nonce };
  }));
  return { baseFee: block.baseFeePerGas ?? 0n, rows };
}

// ---------------------------------------------------------------------------
// TELEGRAM BOT
// ---------------------------------------------------------------------------
initWallets();
const bot = new Bot(TELEGRAM_BOT_TOKEN);
let armed: ArmedTx[] = [];
let copies = 1;
let priorityOverride: number | undefined;

const HELP = [
  '🤖 *Universal NFT Mint Bot*',
  '',
  '*Wallet*',
  '`/new` — create · `/import <key|seed>` — import · `/wallets` — list · `/remove <id>`',
  '',
  '*Set what to mint*',
  '`/link <url> [qty] [priceEth]` — auto-resolve a mint page',
  '`/clone <txhash>` — copy an existing successful mint tx',
  '`/func <addr> <ethValue> "mint(uint256)" 2` — from a signature',
  '`/target <addr> <ethValue>` + `/data <hex>` — raw calldata',
  '',
  '*Fire*',
  '`/arm` → `/fire` (fastest) · `/mint` (arm+fire) · `/show` · `/status`',
  '`/copies <n>` · `/gas <gwei>`',
].join('\n');

bot.use(async (ctx, next) => {
  const id = ctx.from?.id;
  if (id === undefined || !AUTHORIZED_USER_IDS.includes(id)) {
    if (id !== undefined) await ctx.reply(`⛔ Unauthorized. Your Telegram id is: ${id}`);
    return;
  }
  await next();
});

const fmtFire = (r: FireResult[], ms: number) =>
  [`🚀 Fired ${r.length} tx in ${ms}ms`, ...r.map((x) => (x.hash ? `✅ ${x.label}: \`${x.hash}\`` : `❌ ${x.label}: ${x.error}`))].join('\n');
function targetLine(): string {
  const t = getTarget();
  if (!t) return '⚠️ no target set';
  return `🎯 ${t.note}\nto: \`${t.to}\`\nvalue: ${formatEther(t.value)} · data: ${t.data.length > 12 ? t.data.slice(0, 12) + '… (' + ((t.data.length - 2) / 2) + ' bytes)' : t.data}`;
}
const newWalletMsg = (address: string, privateKey: string) => [
  '🆕 *New wallet created*', `address: \`${address}\``, '',
  '🔑 *Private key — save it now (shown once):*', `\`${privateKey}\``, '',
  "⚠️ Hot/burner wallet only. Telegram isn't end-to-end encrypted; keep funds minimal. Set `WALLET_PASSWORD` to encrypt the keystore.",
].join('\n');

const onboardKb = new InlineKeyboard().text('🆕 Create new wallet', 'w_new').text('📥 Import wallet', 'w_import');

bot.command(['start', 'help'], (ctx) =>
  walletCount() === 0
    ? ctx.reply('👋 *No wallet yet.* Choose one to begin:', { parse_mode: 'Markdown', reply_markup: onboardKb })
    : ctx.reply(HELP, { parse_mode: 'Markdown' }));

bot.callbackQuery('w_new', async (ctx) => {
  await ctx.answerCallbackQuery();
  const { address, privateKey } = createWallet();
  try {
    await ctx.reply(newWalletMsg(address, privateKey), { parse_mode: 'Markdown' });
  } catch {
    await ctx.reply(`New wallet created\n\naddress:\n${address}\n\nprivate key (SAVE THIS NOW, shown once):\n${privateKey}\n\nHot/burner wallet only. Set WALLET_PASSWORD to encrypt the keystore.`);
  }
});
bot.callbackQuery('w_import', async (ctx) => {
  await ctx.answerCallbackQuery();
  await ctx.reply('Send:  `/import <private key>`  or  `/import <12/24-word seed phrase>`\n\n⚠️ Delete your message afterwards — the key passes through Telegram.', { parse_mode: 'Markdown' });
});

bot.command('new', async (ctx) => {
  const { address, privateKey } = createWallet();
  try {
    await ctx.reply(newWalletMsg(address, privateKey), { parse_mode: 'Markdown' });
  } catch {
    await ctx.reply(`New wallet created\n\naddress:\n${address}\n\nprivate key (SAVE THIS NOW, shown once):\n${privateKey}\n\nHot/burner wallet only. Set WALLET_PASSWORD to encrypt the keystore.`);
  }
});
bot.command('import', async (ctx) => {
  const raw = ctx.match.trim();
  if (!raw) return ctx.reply('usage: /import <private key>  OR  /import <12/24-word seed phrase>');
  try {
    let added: string[];
    const words = raw.split(/\s+/);
    if (/^(0x)?[0-9a-fA-F]{64}$/.test(raw)) added = [addPrivateKey(raw)];
    else if ([12, 15, 18, 21, 24].includes(words.length)) added = importMnemonic(raw, 1);
    else return ctx.reply('unrecognized input — expected a 64-hex private key or a 12/24-word seed phrase');
    await ctx.reply(`📥 Imported ✅\n${added.map((a) => `\`${a}\``).join('\n')}\n\n⚠️ Delete your message above. Wallets now: ${walletCount()}.`, { parse_mode: 'Markdown' });
  } catch (e) { await ctx.reply(`import error: ${e instanceof Error ? e.message : String(e)}`); }
});
bot.command('wallets', (ctx) => {
  const w = walletList();
  if (!w.length) return ctx.reply('no wallets yet — /new or /import');
  const enc = walletsEncrypted ? '🔒 encrypted keystore' : '⚠️ UNENCRYPTED keystore (set WALLET_PASSWORD)';
  return ctx.reply([enc, ...w.map((x) => `${x.label} \`${x.address}\``)].join('\n'), { parse_mode: 'Markdown' });
});
bot.command('remove', (ctx) => {
  const q = ctx.match.trim();
  if (!q) return ctx.reply('usage: /remove <label|address>');
  return ctx.reply(removeWallet(q) ? `removed ${q}. Wallets now: ${walletCount()}` : `not found: ${q}`);
});

bot.command('show', (ctx) => ctx.reply(targetLine(), { parse_mode: 'Markdown' }));
bot.command('copies', (ctx) => {
  const n = parseInt(ctx.match, 10);
  if (Number.isFinite(n) && n > 0) { copies = n; return ctx.reply(`copies set to ${n} per wallet`); }
  return ctx.reply(`copies is currently ${copies}`);
});
bot.command('gas', (ctx) => {
  const g = parseFloat(ctx.match);
  if (Number.isFinite(g) && g > 0) { priorityOverride = g; return ctx.reply(`priority fee override: ${g} gwei`); }
  priorityOverride = undefined;
  return ctx.reply('priority override cleared (using default)');
});

bot.command('link', async (ctx) => {
  const parts = ctx.match.trim().split(/\s+/).filter(Boolean);
  const url = parts[0];
  if (!url) return ctx.reply('usage: /link <mint-page-url> [qty] [priceEth]');
  if (walletCount() === 0) return ctx.reply('create or import a wallet first: /new or /import');
  const qty = parts[1] && Number(parts[1]) > 0 ? Number(parts[1]) : copies;
  try {
    const parsed = parseMintUrl(url);
    if (!parsed.address) return ctx.reply("❌ couldn't find a contract address in that link. Grab a successful mint tx hash and use /clone <txhash>.");
    if (parsed.chainId && parsed.chainId !== CHAIN_ID) return ctx.reply(`⚠️ that link looks like chain ${parsed.chainId}, but the bot is on ${CHAIN_ID}. Update CHAIN_ID + RPC_URLS.`);
    await ctx.reply('🔎 resolving contract…');
    const r = await resolveMint({ address: parsed.address, chainId: CHAIN_ID, recipient: firstWallet().address, qty, priceOverrideEth: parts[2] });
    commitTarget({ to: r.to, value: r.value, data: r.data, note: r.note });
    const lines = ['Resolved ✅', targetLine()];
    if (r.warnings.length) lines.push('', ...r.warnings.map((w) => `⚠️ ${w}`));
    lines.push('', 'Sanity-check the value, then `/arm` → `/fire` (or `/mint`).');
    await ctx.reply(lines.join('\n'), { parse_mode: 'Markdown' });
  } catch (e) { await ctx.reply(`link error: ${e instanceof Error ? e.message : String(e)}`); }
});

bot.command('clone', async (ctx) => {
  const hash = ctx.match.trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(hash)) return ctx.reply('usage: /clone 0x<64-hex tx hash>');
  try { setFromTx(await getReferenceTx(hash as Hex), hash); await ctx.reply('Cloned ✅\n' + targetLine(), { parse_mode: 'Markdown' }); }
  catch (e) { await ctx.reply(`clone error: ${String(e)}`); }
});
bot.command('func', async (ctx) => {
  const m = ctx.match.match(/^(\S+)\s+(\S+)\s+"([^"]+)"\s*(.*)$/);
  if (!m) return ctx.reply('usage: /func <addr> <ethValue> "mint(uint256)" <args...>');
  const [, addr, val, sig, rest] = m;
  try { setFromSignature(addr, val, sig, rest.trim() ? rest.trim().split(/\s+/) : []); await ctx.reply('Encoded ✅\n' + targetLine(), { parse_mode: 'Markdown' }); }
  catch (e) { await ctx.reply(`func error: ${String(e)}`); }
});
let pendingTarget: { to: string; val: string } | null = null;
bot.command('target', (ctx) => {
  const [addr, val] = ctx.match.trim().split(/\s+/);
  if (!addr || !val) return ctx.reply('usage: /target <addr> <ethValue>  (then send /data <hex>)');
  pendingTarget = { to: addr, val };
  return ctx.reply(`target set to ${addr} @ ${val} — now send \`/data 0x...\``, { parse_mode: 'Markdown' });
});
bot.command('data', (ctx) => {
  if (!pendingTarget) return ctx.reply('set /target <addr> <ethValue> first');
  try { setRaw(pendingTarget.to, pendingTarget.val, ctx.match.trim()); pendingTarget = null; return ctx.reply('Raw calldata set ✅\n' + targetLine(), { parse_mode: 'Markdown' }); }
  catch (e) { return ctx.reply(`data error: ${String(e)}`); }
});

bot.command('status', async (ctx) => {
  try {
    const { baseFee, rows } = await statusReport();
    const lines = rows.map((r) => `${r.label} \`${r.address}\`\n   bal: ${formatEther(r.balance)} · nonce: ${r.nonce}`);
    await ctx.reply([
      `⛽ base fee ${formatGwei(baseFee)} gwei · ${chain.name} (${chain.id})`,
      `tip override: ${priorityOverride ?? 'off'} · copies: ${copies}`,
      targetLine(), '',
      ...(lines.length ? lines : ['(no wallets — /new or /import)']),
    ].join('\n'), { parse_mode: 'Markdown' });
  } catch (e) { await ctx.reply(`status error: ${String(e)}`); }
});

bot.command('arm', async (ctx) => {
  try {
    const t0 = Date.now();
    const s = await arm(copies, priorityOverride);
    armed = s.txs;
    await ctx.reply([
      `🔫 Armed ${armed.length} tx across ${armed.length / copies} wallet(s) in ${Date.now() - t0}ms`,
      `maxFee ${formatGwei(s.maxFeePerGas)} · tip ${formatGwei(s.maxPriorityFeePerGas)} gwei · gas ${s.gas}`,
      'Send `/fire` when the mint opens.',
    ].join('\n'), { parse_mode: 'Markdown' });
  } catch (e) { await ctx.reply(`arm error: ${e instanceof Error ? e.message : String(e)}`); }
});
bot.command('fire', async (ctx) => {
  if (armed.length === 0) return ctx.reply('nothing armed — run `/arm` first', { parse_mode: 'Markdown' });
  const t0 = Date.now();
  const results = await fire(armed);
  armed = [];
  await ctx.reply(fmtFire(results, Date.now() - t0), { parse_mode: 'Markdown' });
});
bot.command('mint', async (ctx) => {
  try { const t0 = Date.now(); const s = await arm(copies, priorityOverride); await ctx.reply(fmtFire(await fire(s.txs), Date.now() - t0), { parse_mode: 'Markdown' }); }
  catch (e) { await ctx.reply(`mint error: ${e instanceof Error ? e.message : String(e)}`); }
});

bot.catch((err) => console.error('bot error:', err));
console.log(`Starting mint bot on ${chain.name} (${chain.id})...`);
await bot.start({ onStart: (me) => console.log(`@${me.username} live. Wallets: ${walletCount()}. Authorized: ${AUTHORIZED_USER_IDS.join(', ')}`) });
