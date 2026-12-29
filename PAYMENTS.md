# How Aegis makes money

The v1 code is open source and runs locally — it does **not** charge anyone yet.
That's deliberate: the free local version is your proof and portfolio piece.
Money comes from the hosted version (companies don't want to run their own
server) and from a paid license for the team features.

## The simple mental model

You sell two things:

1. **Hosted Aegis** — customers create an account, paste their drox/OpenAI key,
   get a URL like `https://guard.getaegis.dev/v1/chat/completions` plus the
   dashboard. You charge a monthly subscription. This is the main product.
2. **Aegis Pro self-hosted** — companies that must keep everything on their
   own network buy a yearly license key you paste into `aegis.json`. Same
   binary, extra features gated by the key (SSO, signed audit export, unlimited
   agents, priority support).

Nobody pays for the code itself; they pay because running, securing, updating
and supporting it is work.

## Suggested pricing (start simple)

| Plan | Price | What's included |
|---|---|---|
| Community | Free | Self-hosted, 1 agent, 1,000 requests/day, all core protection |
| Team (hosted) | $49/month | Hosted guard dashboard, 5 agents, 20,000 requests/month, 500 image scans, email alerts |
| Business (hosted) | $199/month | 25 agents, 200,000 requests, 5,000 scans, audit export, SSO, support |
| Pro self-hosted | $299/year | License for unlimited agents + team features on their own server |

Usage overage: $0.20 per extra 1,000 requests, $0.01 per extra scan — or just
nudge them to the next plan. Start with one paid plan ($49) and adjust after
talking to real users. Don't spend weeks on billing before you have a customer.

## How payments actually work (Stripe)

Stripe is the standard checkout provider. You only need three pieces:

1. **A checkout page** — Stripe Checkout (hosted page) or a Payment Link from
   the Stripe dashboard. No card data touches your server.
2. **A webhook** — when a payment succeeds, Stripe calls
   `POST https://api.yourdomain.com/stripe/webhook`. You verify the signature,
   then create/update the customer's row in your database:
   `customer_email, plan, status='active', expires_at`.
3. **A gate in the code** — each API request checks the customer's API key in
   your database: active plan? under quota? If not → `402 payment_required`.
   The dashboard shows usage and a "Manage billing" button linking to Stripe's
   customer portal (cancel/upgrade handled by Stripe).

That's the whole loop. In Python with stdlib you can call Stripe's REST API
with `urllib.request` and Stripe's official webhook signature check needs only
`hmac` + `hashlib`. No framework required.

## Order of operations to make the first dollar

1. Put a "Hire / Book a demo" email button on the README and landing page.
2. Create a Stripe account and one $49/month Payment Link.
3. Deploy the hosted version (a $6–12/month VPS or Fly.io/Render) with HTTPS.
4. Add the license gate + Stripe webhook when someone says yes.
5. Talk to 10 AI-heavy teams; sell the risk reduction ("we log every agent,
   block leaks before they leave, require approval for payments/writes"),
   not the tech.

## What is NOT in v1 yet

No account system, no Stripe keys, no hosted deployment. The current code is
the engine: policies, guard proxy, approval queue, audit log, image scanner,
dashboard. Billing and multi-tenant hosting are the next layer once someone
actually wants to pay.
