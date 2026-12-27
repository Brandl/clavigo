# Working on Clavigo

- Keep the root README focused on the project and getting started. Put guides, architecture, security and the roadmap under `docs/`, illustrations under `docs/figures/`, and link new guides from `docs/README.md`.
- Make credential management useful without a broker. Start with the developer’s existing files and applications. Introduce scoped operations when the caller needs a result without receiving the key. Never describe a grant deadline as expiry of the provider credential.
- Start with a task someone needs to finish. State what they can do afterward and what still requires their trust.
- Use fictional projects, identities, machines and disposable credentials in examples, tests and screenshots. Never borrow private details from the operator’s environment or other conversations. Introduce the task before showing the permissions it needs.
- Keep the publisher’s signing tools, operator runbooks and device inventories outside this public checkout. Reusable key operations and update verification belong here. Neither may depend on the publisher’s tooling.
- Give each task one clear public workflow. Reuse existing terms and commands. Add a concept or option only when an existing one cannot express a concrete need. Keep internal bookkeeping out of routine use.
- When the design changes, remove the superseded API, implementation and examples in the same milestone. Update help, tests, guides and diagrams together. Do not add compatibility aliases or fallback readers. When the vault schema changes, ship and test the required database migrations as part of `clavigo update`. Never migrate on ordinary vault open. Fail clearly on unsupported data; never silently overwrite it.
- Give each line a job. Delete prose that repeats the code, tests that repeat one another, and options without a caller. Prefer a clear name over a clever shortcut.
- Write for the peer who will maintain this next year. Explain surprising choices in plain language. Skip sales copy, decorative formatting and emoji.
- Minimize the complexity we own, not the dependency count. Weigh the code a dependency replaces against the work of integrating, updating and trusting it.
- Share decisions across protocols. Keep enforcement where the protocol is understood. Add an abstraction when a second use shows what belongs in it.
- Treat agents as first-class CLI users. Keep `clavigo help agents` and `docs/AGENT-GUIDE.md` in sync through embedding. Point Clavigo errors to that guide on stderr. Preserve machine-readable output, exit status and the distinction between denial and uncertain dispatch.
- Test the promise at the boundary. Run the client, broker and a real local upstream. Check what each party observed, especially after denial or revocation. Mocking the decision proves little.
- Run documentation examples from a fresh shell. Distinguish standalone defaults from explicit settings, name the terminal for each step and check what a second terminal actually inherits. Never put secrets in copyable arguments.
- Render changed diagrams at README width. Check labels, arrows, accessible titles and descriptions against the example. Regenerate screenshots from the current UI with fictional data.

## Authority and safe defaults

- Never change broker, vault or identity because a connection failed, a session expired or a directory changed. Reject missing or conflicting authority. Never bypass certificate verification.
- Keep unlocking, authenticating and authorizing separate. Check current authority on every operation. An administrator confirming intent is not independent approval. Never imply same-account execution isolates an agent.
- Never auto-approve, auto-elevate or retry uncertain dispatch. Plaintext release always requires a distinct disclosure decision. Never overwrite an existing vault or cache an unlocked key on disk for convenience.
- Keep policy and accounting independent of transports. Test denial and ambiguity before dispatch, including what was charged and what reached the upstream.

## Milestones

- Keep `docs/PLAN.md` hierarchical. Mark completed work in a subsequent commit as `- [x] ~~Completed task.~~ (abc1234)` using the actual resolving commit. Automated runs do not establish human usability.
- Keep each change small enough to review in one sitting. Separate unrelated cleanup. Report what you ran, what remains unproven and which decision comes next. Pause between milestones for review.
