# Team content drafts — adapt to the official content guide

Each member must make their own article, social post, and video. Check the official guide for required length, platform, hashtags, and format. Add each person's own contribution and voice.

## Article draft
# Why Cybersecurity Agents Need Memory, Not Just Better Prompts
*(ThreatTrace – Adaptive Cyber Threat Intelligence Agent)*

Security alerts rarely exist in isolation. A login anomaly may look ordinary on its own, but its relationship to earlier activity can change how an analyst prioritizes it. Many AI demonstrations focus on generating a response to one prompt. In operational security work, useful context accumulates over time.

ThreatTrace explores a memory-based approach to defensive investigation. When a new alert arrives, the system extracts observable indicators and requests relevant prior investigation context from Hindsight. The analysis model considers that context alongside the current evidence. After the investigation, the alert, assessment, and analyst feedback are retained in Hindsight for later retrieval, and the UI shows exactly which memories were recalled.

Memory should not be treated as proof. A familiar IP address does not automatically mean an attack, and an earlier false positive should not suppress a new alert without checking current evidence. ThreatTrace therefore presents triage assistance rather than an automatic verdict and keeps the analyst responsible for the final decision.

The prototype demonstrates a practical idea: an agent can become more consistent when it retrieves relevant experience, explains how that experience relates to a new case, and incorporates human feedback. Persistent memory should improve continuity while preserving transparency and human oversight.

## Social post draft
We’re building **ThreatTrace**, a memory-powered cybersecurity investigation agent.

Instead of treating every alert as a brand-new conversation, ThreatTrace uses Hindsight to recall related investigations, combine that context with current evidence, and retain analyst feedback for future cases.

Our focus is useful memory, explainable triage, and human oversight — not automated verdicts.

#AI #Cybersecurity #AIAgents #Hindsight #Hackathon

## Video outline (45–60 seconds)
- 0–8 sec: “Security alerts rarely happen in isolation.”
- 8–18 sec: Show the first synthetic alert and report.
- 18–30 sec: Show the "Stored in Hindsight" retain status.
- 30–43 sec: Submit a related alert and show recalled memory.
- 43–53 sec: Show analyst feedback being retained.
- 53–60 sec: “ThreatTrace connects investigation experience over time while keeping analysts in control.”

Each member should personalize their own content and follow the official content guide.


> Before publishing, replace any claim here with what you actually observed in your own live run (screenshots of the recalled memory and the retained feedback). Do not claim results you did not see.
