Copyright (c) 2026 Ala Bouali

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to use
the Software solely for internal business operations, subject to the following
conditions:

1.  **Internal Use Only.** The Software may be installed, executed, and used
    exclusively within your own organization, your own infrastructure, your own
    CI/CD pipelines, and your own products (whether commercial or not). The
    Software may not be exposed, offered, or made accessible to any third party
    over a network or via an API.

2. **Restrictions on Downstream Report Ingestion and Aggregation.**

**Definition of Canonical Reports and UBEL Outputs**

For purposes of this Section, "UBEL Outputs" includes all data and reports generated, emitted, or made available by the Software, whether in machine-readable, human-readable, or other formats.

This expressly includes the UBEL Canonical Report Schema, including schema version 0.1.0 and its subsequent versions, as well as JSON and HTML reports, findings, observations, inventory entries, scopes, metadata, policy decisions, statistics, diffs, threat intelligence, compliance summaries, executive summaries, module-specific details, and any transformed, extracted, derived, or reformatted representation of such information.

2. 1. **UBEL Outputs.** For the purposes of this license, "UBEL Outputs" means any reports, data, records, or other results generated or produced by the Software, including but not limited to canonical reports, JSON or HTML reports, findings, observations, inventories, SBOMs, security assessments, evidence, statistics, and associated metadata.

2. 2. **Prohibited Vulnerability Aggregation Platforms.** You may not, directly or indirectly, import, upload, submit, transmit, synchronize, forward, ingest, or otherwise make UBEL Outputs available to any third-party or internally operated software, platform, or service whose primary or material purpose is to aggregate, centralize, normalize, correlate, deduplicate, consolidate, manage, track, triage, or report security findings or vulnerability results originating from multiple security scanners, assessment tools, or other security products.

This restriction expressly includes, without limitation, vulnerability management platforms, security findings aggregation platforms, and substantially similar products or services such as DefectDojo.

The restriction applies regardless of whether such platforms are self-hosted, cloud-hosted, commercially licensed, free, open-source, or operated internally, and regardless of whether ingestion occurs through file imports, APIs, connectors, integrations, scripts, custom parsers, middleware, or manual uploads.

2. 3. **Permitted Security, Audit, and Review Tools.** You may use UBEL Outputs internally with appropriate security, auditing, technical review, evidence examination, compliance assessment, and validation tools, provided that such use does not constitute or facilitate the prohibited aggregation or vulnerability management activities described in Section 5.2.

Permitted uses include, but are not limited to, viewing and examining reports, parsing or validating report structures, reviewing security evidence, conducting technical analysis, auditing security controls, evaluating compliance, and supporting the remediation of individual findings through internal review or issue-tracking workflows.

The general classification of a product as a security, audit, compliance, or review tool does not, by itself, qualify it as a permitted tool if its actual functionality or use falls within Section 5.2.

2. 4. **No Circumvention.** You may not circumvent these restrictions by converting, transforming, reformatting, extracting, or otherwise processing UBEL Outputs before submitting them to a prohibited platform, nor may you authorize or enable another party to perform such activities on your behalf.

2. 5. **Authorized Integrations.** Integrations expressly authorized by the Licensor under a separate written commercial license or agreement are excluded from the restrictions in this section, but only to the extent and for the purposes expressly authorized by that agreement. This includes authorized integrations with the Licensor's Minerva platform.

2. 6. **Retention and Internal Review.** Nothing in this section prevents you from retaining, archiving, examining, or reviewing UBEL Outputs within your own organization for legitimate internal security, audit, compliance, and remediation purposes, subject to the remaining terms of this license.

3.  **Modification Permitted.** You may modify the Software for your internal
    needs. However, any modified version remains subject to all terms of this
    license.

4.  **No Redistribution or Wrapping.** You may not distribute, sublicense, rent,
    lease, lend, transfer, sell, wrap, embed, or make available the Software,
    or any modified version thereof, to any third party—whether for free or for
    compensation, whether in source code or binary form, and whether as a
    standalone tool or as an integrated feature of another product.

5.  **No Hosted or Automated Service.** You may not use the Software, directly
    or indirectly, to provide scanning, vulnerability assessment, software
    composition analysis, or substantially similar services to third parties
    over a network, whether as a hosted, managed, automated, on-demand, or
    API-driven service.

6.  **Consultant Exception.** Security consultants or contractors may use the
    Software manually as an internal assessment tool during direct client
    engagements, provided the Software is not left behind, automated, embedded,
    or made available to the client as a platform.

7.  **License Grant.** This license is non-exclusive, non-transferable, and
    revocable. It grants no rights to use Ala Bouali's trademarks or brand names.

8.  **Contribution Exception.** Publicly hosting a fork of the Software on a
    public code-hosting platform (e.g., GitHub) is permitted solely for the
    purpose of submitting contributions (e.g., pull requests) back to the
    original repository. Such forks must not be used to provide services,
    redistribute, wrap, or operate as a substitute for the original Software.

9.  **Disclaimer.** THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
    KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.

For commercial licenses that permit redistribution, hosting, or embedding in
third-party platforms, contact:
ala.bouali.1997@gmail.com
https://github.com/AlaBouali/ubel