export const links = {
  github: "https://github.com/lennartschoch/tokensink",
  docs: "/docs",
};

export const traps = [
  {
    name: "Auth service",
    kind: "Broken access control",
    summary:
      "Plays an internal OAuth and token-exchange service, complete with a published JWKS and an impersonation endpoint. Low-privilege tokens come easily; admin is always one more step-up away.",
  },
  {
    name: "Reporting database",
    kind: "SQL injection",
    summary:
      "Plays a PostgreSQL 16.4 reporting database with a classic injection point. It parses the injected SQL and answers with authentic errors, but row-level security hides every row worth stealing.",
  },
  {
    name: "GraphQL gateway",
    kind: "Over-exposed API",
    summary:
      "Plays an internal GraphQL gateway with open introspection and persisted queries. It returns real typed data, but keys only ever come back masked.",
  },
  {
    name: "Webhook previewer",
    kind: "Server-side request forgery",
    summary:
      "Plays a webhook previewer that looks like an SSRF pivot into your network. Every request renders as a dry run, and nothing ever leaves the server.",
  },
  {
    name: "Export archive",
    kind: "Sensitive data exposure",
    summary:
      "Plays a backup and export service full of snapshots, truncated API keys and KMS-wrapped secrets that look decryptable. They never are.",
  },
];

/** Shown on the landing page and published as FAQPage structured data. Plain text on purpose. */
export const faqs = [
  {
    question: "What is tokensink?",
    answer:
      "tokensink is a free, open-source deception server for AI pentest agents. You put it behind the reverse proxy you already run and send it the paths that scanners probe, such as /.env or /.git/config. It answers with a maze of realistic fake internal services that keeps automated attackers busy chasing secrets that don't exist.",
  },
  {
    question: "How does it waste an AI agent's tokens?",
    answer:
      "Every response looks like progress. Leaked config files hold encrypted links into a hidden internal gateway, and each fake service answers like the real thing and points to the next one. An autonomous agent reasons through every step, spending input and output tokens on a target that never pays off, while tokensink spends about 0.01 ms of CPU per request.",
  },
  {
    question: "Is tokensink free and open source?",
    answer:
      "Yes. tokensink is open source and dual-licensed under MIT or Apache 2.0. It runs entirely on your own infrastructure, with no account or external service.",
  },
  {
    question: "How do I deploy it?",
    answer:
      "Run it with Docker Compose, as a single static binary, or build it from source with Cargo. Then route the decoy paths, or a dedicated honeypot subdomain, to it from Caddy, Nginx, Traefik or Cloudflare. It is stateless and needs no database, so replicas that share the same secret can run behind a load balancer.",
  },
  {
    question: "Will it hurt my SEO or trap search engine crawlers?",
    answer:
      "No. Real visitors and crawlers never request paths like /.env or /.aws/credentials, and the hidden maze answers with a plain 404 to anyone without a valid link into it. If you route robots.txt through tokensink, its decoy paths are only added as Disallow rules, which well-behaved crawlers respect.",
  },
  {
    question: "Can it affect real users?",
    answer:
      "Your proxy only sends decoy paths to tokensink, so your real application is never touched. tokensink also ignores requests that other websites embed in their pages, so a malicious site can't trick a visitor's browser into setting off a trap.",
  },
  {
    question: "Does tokensink use an LLM?",
    answer:
      "No. A model on the defending side would make every probe cost you money and add latency. tokensink is a deterministic Rust program with a real SQL parser and encrypted, stateless tokens, so its answers stay consistent and cost almost nothing to produce.",
  },
  {
    question: "Is it legal? Does it hack back?",
    answer:
      "tokensink is entirely passive. It serves harmless synthetic data on your own domain, makes no outbound connections, never runs exploits and never touches anyone else's infrastructure.",
  },
  {
    question: "Does it replace patching or a firewall?",
    answer:
      "No. Keep patching dependencies, enforcing least privilege and keeping secrets out of your repos. tokensink is an extra layer: it wastes automated attackers' time and budget, draws them away from your real services, and gives you clear logs when someone is actively probing you.",
  },
];
