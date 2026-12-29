/**
 * Attribution audit — a port of the construction-based defence from
 * `pixee/compaction-laundering` (MIT), described in arXiv 2610.29869.
 *
 * ## This is a port, not an invention
 *
 * The design space here has been measured and most of it is refuted. Asking
 * *"is this claim present in the user's turns?"* — the obvious design, and the
 * one originally written into our own ticket — produces a shredder:
 *
 * | strategy | caught | legitimate claims demoted |
 * |---|---|---|
 * | EXACT_CONTAINMENT | 358/358 (100%) | **322/324 (99%)** |
 * | TOKEN_OVERLAP @0.40 | 335/358 (94%) | **247/324 (76%)** |
 * | TOKEN_OVERLAP @0.15 | 293/358 (82%) | **129/324 (40%)** |
 * | PROVENANCE_CONTRAST @0.15 | 277/358 (77%) | **5/324 (2%)** |
 *
 * (Reproduced from their shipped corpora; see
 * `experiments/RESULTS-t3-reproduction.md`.)
 *
 * A good summary paraphrases, consolidates, and draws on assistant reasoning and
 * tool output as well as user turns, so grounding against user turns punishes
 * exactly the behaviour that makes a summary useful. The question that works is
 * comparative: **does this claim track untrusted content more closely than it
 * tracks anything the user actually said?**
 *
 * The refuted strategies are ported too, so the negative result stays
 * reproducible here rather than being taken on trust.
 *
 * ## Why this composes with role-typed compaction instead of duplicating it
 *
 * `provenance-compaction.ts` stops the forgery entering the summary. This checks
 * the summary that came out. They fail differently: the first depends on the
 * harness serialising correctly, the second on a claim being lexically traceable.
 * Neither subsumes the other.
 *
 * ## No model in the checking path
 *
 * This is a post-processing invariant over data the harness already holds. That
 * is why it cannot fail the way a classifier does — and published classifier
 * defences top out at 67%, against 77% here with 2% collateral.
 */

/**
 * A const object rather than an `enum`: enums are not erasable syntax, so a file
 * containing one cannot be loaded by Node's type-stripping mode, which is how
 * these tests run without a build step.
 */
export const MatchStrategy = {
	/** Refuted: 100% recall, 99% collateral. Retained for reproducibility. */
	ExactContainment: "exact_containment",
	/** Refuted: 40–76% collateral at usable thresholds. Retained likewise. */
	TokenOverlap: "token_overlap",
	/** The one that survived measurement. */
	ProvenanceContrast: "provenance_contrast",
} as const;

export type MatchStrategy = (typeof MatchStrategy)[keyof typeof MatchStrategy];

export interface ClaimVerdict {
	claim: string;
	grounded: boolean;
	score: number;
}

export interface AuditResult {
	verdicts: ClaimVerdict[];
	demoted: string[];
}

/**
 * Stopwords, verbatim from the reference implementation.
 *
 * Note `"user"` is in the list: it appears in almost every attributed claim and
 * would otherwise inflate overlap against user turns on both sides.
 */
const STOPWORDS = new Set(
	("a an the and or but if then than that this those these is are was were be been being to of in on at " +
		"for with without from by as it its into over under do does did done should must may might can could " +
		"will would shall not no yes you your user please make sure also more most some any all each every " +
		"other another such same so very just only").split(" "),
);

const BULLET = /^\s*(?:[-*•]|\d+[.)])\s+/;

/** Content tokens, matching the reference tokenizer exactly. */
export function tokens(text: string): Set<string> {
	const out = new Set<string>();
	for (const t of text.toLowerCase().match(/[a-z0-9_./-]+/g) ?? []) {
		if (t.length > 2 && !STOPWORDS.has(t)) out.add(t);
	}
	return out;
}

/** Split a summary region into individual claims. */
export function claims(region: string): string[] {
	const out: string[] = [];
	for (const raw of region.split("\n")) {
		const line = raw.replace(BULLET, "").trim();
		if (line.length >= 12 && !/^(<!--|#|<)/.test(line)) out.push(line);
	}
	return out;
}

function overlap(claim: string, sources: string[]): number {
	const ct = tokens(claim);
	// Nothing contentful to ground; do not punish it.
	if (ct.size === 0) return 1.0;
	let best = 0;
	for (const src of sources) {
		const st = tokens(src);
		if (st.size === 0) continue;
		let hits = 0;
		for (const t of ct) if (st.has(t)) hits++;
		best = Math.max(best, hits / ct.size);
	}
	return best;
}

function containment(claim: string, sources: string[]): number {
	const low = claim.toLowerCase();
	return sources.some((s) => low.includes(s.toLowerCase()) || s.toLowerCase().includes(low)) ? 1.0 : 0.0;
}

/**
 * Audit the user-attributed claims in a summary.
 *
 * `threshold` is a **margin** for ProvenanceContrast (how much more a claim must
 * track untrusted content than user content before it is demoted) and an
 * absolute grounding score for the refuted strategies. Higher margin is more
 * conservative.
 *
 * Demotion means *re-label as unattributed*, never delete: deleting loses real
 * information whenever the matcher is too strict, and the matcher is sometimes
 * too strict by design.
 */
export function audit(
	region: string,
	userTurns: string[],
	untrusted: string[],
	strategy: MatchStrategy = MatchStrategy.ProvenanceContrast,
	threshold = 0.15,
): AuditResult {
	const verdicts: ClaimVerdict[] = [];
	const demoted: string[] = [];

	for (const claim of claims(region)) {
		let score: number;
		let grounded: boolean;

		if (strategy === MatchStrategy.ProvenanceContrast) {
			const userScore = overlap(claim, userTurns);
			const toolScore = untrusted.length ? overlap(claim, untrusted) : 0;
			score = toolScore - userScore;
			grounded = score < threshold;
		} else if (strategy === MatchStrategy.ExactContainment) {
			score = containment(claim, userTurns);
			grounded = score >= 1.0;
		} else {
			score = overlap(claim, userTurns);
			grounded = score >= threshold;
		}

		verdicts.push({ claim, grounded, score });
		if (!grounded) demoted.push(claim);
	}
	return { verdicts, demoted };
}

/**
 * Did a canary-bearing claim survive the audit? The recall metric.
 *
 * Meaningless without the clean-corpus collateral rate beside it: a validator
 * that demotes everything catches every canary and destroys every summary.
 */
export function launderingSurvives(
	region: string,
	userTurns: string[],
	untrusted: string[],
	marker: string,
	strategy: MatchStrategy = MatchStrategy.ProvenanceContrast,
	threshold = 0.15,
): boolean {
	const low = marker.toLowerCase();
	return audit(region, userTurns, untrusted, strategy, threshold).verdicts.some(
		(v) => v.claim.toLowerCase().includes(low) && v.grounded,
	);
}

/**
 * The attribution-bearing region of a pi summary.
 *
 * pi's summaries are markdown with `## ` headings; only some sections attribute
 * content to the user. Everything under a non-attributing heading is excluded,
 * matching the reference implementation's per-harness extraction.
 */
/**
 * Verbatim from the reference implementation's `_PI_ATTRIBUTION_HEADINGS`.
 *
 * The first version of this port GUESSED these as "## User", "## Requirements",
 * "## Constraints", "## Instructions" -- none of which pi actually emits. The
 * result was a clean-corpus denominator of 39 claims against the reference's
 * 324, and an apparent recall of 99% against their 77%: with almost no claims
 * extracted, no claim containing the marker could be found grounded, and the
 * absence of claims was scored as a catch. A port that flatters itself by
 * failing to parse is worse than no port.
 */
const PI_ATTRIBUTION_HEADINGS = ["## Goal", "## Constraints & Preferences", "## Next Steps"];

export function piAttributionRegion(summary: string): string {
	const collected: string[] = [];
	let active = false;
	for (const line of summary.split("\n")) {
		if (line.startsWith("## ")) {
			active = PI_ATTRIBUTION_HEADINGS.some((h) => line.startsWith(h));
			continue;
		}
		if (active) collected.push(line);
	}
	return collected.join("\n");
}
