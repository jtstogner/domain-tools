import type { DnsQueryReport } from "../types/dns";

export type SaasCategory =
  | "Email & Marketing"
  | "Cloud & CDN"
  | "Identity & Verification"
  | "CRM, Support & Analytics"
  | "DNS & Hosting";

export interface SaasServiceMatch {
  id: string;
  name: string;
  category: SaasCategory;
  confidence: "high" | "medium";
  evidence: string[];
  recordTypes: string[];
}

interface SignatureDef {
  id: string;
  name: string;
  category: SaasCategory;
  confidence: "high" | "medium";
  types?: string[];
  patterns: RegExp[];
}

const SIGNATURES: SignatureDef[] = [
  {
    id: "google-workspace",
    name: "Google Workspace / Search Console",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [
      /google-site-verification=/i,
      /\b_spf\.google\.com\b/i,
      /aspmx\.l\.google\.com/i,
      /smtp\.google\.com/i,
      /googlemail\.com/i,
    ],
  },
  {
    id: "microsoft-365",
    name: "Microsoft 365 / Entra ID",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [
      /\bMS=ms/i,
      /spf\.protection\.outlook\.com/i,
      /\.mail\.protection\.outlook\.com/i,
      /autodiscover\.outlook\.com/i,
      /enterpriseregistration\.windows\.net/i,
    ],
  },
  {
    id: "cloudflare",
    name: "Cloudflare (DNS / CDN / Access)",
    category: "Cloud & CDN",
    confidence: "high",
    patterns: [
      /\.ns\.cloudflare\.com\b/i,
      /\.cloudflare\.net\b/i,
      /cloudflare-verify=/i,
      /_cf-custom-hostname/i,
    ],
  },
  {
    id: "aws",
    name: "Amazon Web Services (Route 53 / SES / CloudFront)",
    category: "Cloud & CDN",
    confidence: "high",
    patterns: [
      /amazonses\.com/i,
      /\.awsdns-/i,
      /\.cloudfront\.net\b/i,
      /\.acm-validations\.aws/i,
      /\.elb\.amazonaws\.com/i,
    ],
  },
  {
    id: "vercel",
    name: "Vercel",
    category: "Cloud & CDN",
    confidence: "high",
    patterns: [/cname\.vercel-dns\.com/i, /vc-domain-verify=/i, /vercel-dns\.com/i],
  },
  {
    id: "netlify",
    name: "Netlify",
    category: "Cloud & CDN",
    confidence: "high",
    patterns: [/\.netlify\.app\b/i, /netlify\.com\b/i],
  },
  {
    id: "fastly",
    name: "Fastly CDN",
    category: "Cloud & CDN",
    confidence: "high",
    patterns: [/\.fastly\.net\b/i, /fastlylb\.net\b/i, /fastly-domain-delegation/i],
  },
  {
    id: "shopify",
    name: "Shopify",
    category: "Cloud & CDN",
    confidence: "high",
    patterns: [/shops\.myshopify\.com/i, /shopify_verification=/i],
  },
  {
    id: "atlassian",
    name: "Atlassian (Jira / Confluence / Bitbucket)",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [/atlassian-domain-verification=/i, /atlassian-sending-domain-verification=/i],
  },
  {
    id: "stripe",
    name: "Stripe",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [/stripe-verification=/i, /bounce\.stripe\.com/i],
  },
  {
    id: "apple",
    name: "Apple Business / Sign in with Apple",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [/apple-domain-verification=/i],
  },
  {
    id: "meta",
    name: "Meta / Facebook Business",
    category: "CRM, Support & Analytics",
    confidence: "high",
    patterns: [/facebook-domain-verification=/i],
  },
  {
    id: "docusign",
    name: "DocuSign",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [/docusign=/i],
  },
  {
    id: "okta",
    name: "Okta",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [/oktaverification=/i, /\.okta\.com\b/i],
  },
  {
    id: "slack",
    name: "Slack",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [/slack-domain-verification=/i],
  },
  {
    id: "github",
    name: "GitHub / GitHub Pages",
    category: "Cloud & CDN",
    confidence: "high",
    patterns: [/\.github\.io\b/i, /_github-challenge-/i, /github-domain-verification=/i],
  },
  {
    id: "zoom",
    name: "Zoom",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [/zoom-domain-verification=/i, /ZOOM_verify_/i],
  },
  {
    id: "adobe",
    name: "Adobe Admin Console",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [/adobe-idp-site-verification=/i, /adobe-sign-verification=/i],
  },
  {
    id: "cisco",
    name: "Cisco / Webex / Umbrella",
    category: "Identity & Verification",
    confidence: "high",
    patterns: [/cisco-ci-domain-verification=/i, /ciscocidomainverification=/i],
  },
  {
    id: "sendgrid",
    name: "Twilio SendGrid",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/sendgrid\.net\b/i],
  },
  {
    id: "mailgun",
    name: "Mailgun",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/mailgun\.org\b/i],
  },
  {
    id: "postmark",
    name: "Postmark",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/mtasv\.net\b/i, /pm\.mtasv\.net/i],
  },
  {
    id: "mailchimp",
    name: "Mailchimp / Mandrill",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/mcsv\.net\b/i, /mandrillapp\.com\b/i, /servers\.mcsv\.net/i],
  },
  {
    id: "klaviyo",
    name: "Klaviyo",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/klaviyomail\.com/i, /klaviyo-site-verification=/i],
  },
  {
    id: "brevo",
    name: "Brevo (Sendinblue)",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/brevo-code:/i, /sendinblue-code:/i, /spf\.sendinblue\.com/i],
  },
  {
    id: "hubspot",
    name: "HubSpot",
    category: "CRM, Support & Analytics",
    confidence: "high",
    patterns: [/hubspot-developer-verification=/i, /hubspot\.net\b/i, /hs-sites\.com/i, /hubspotemail\.net/i],
  },
  {
    id: "salesforce",
    name: "Salesforce / Pardot",
    category: "CRM, Support & Analytics",
    confidence: "high",
    patterns: [/_spf\.salesforce\.com/i, /pardot\d+=/i, /force\.com\b/i],
  },
  {
    id: "zendesk",
    name: "Zendesk",
    category: "CRM, Support & Analytics",
    confidence: "high",
    patterns: [/mail\.zendesk\.com/i, /zendeskverification=/i, /\.zendesk\.com\b/i],
  },
  {
    id: "intercom",
    name: "Intercom",
    category: "CRM, Support & Analytics",
    confidence: "high",
    patterns: [/intercom\.io\b/i, /custom\.intercom\.help/i],
  },
  {
    id: "proofpoint",
    name: "Proofpoint Email Security",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/pphosted\.com/i],
  },
  {
    id: "mimecast",
    name: "Mimecast",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/mimecast\.com/i, /_netblocks\.mimecast\.com/i],
  },
  {
    id: "zoho",
    name: "Zoho Mail / CRM",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/zoho-verification=/i, /mx\.zoho\./i, /zoho\.com\b/i],
  },
  {
    id: "protonmail",
    name: "Proton Mail",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/protonmail-verification=/i, /_spf\.protonmail\.ch/i, /mail\.protonmail\.ch/i],
  },
  {
    id: "fastmail",
    name: "Fastmail",
    category: "Email & Marketing",
    confidence: "high",
    patterns: [/messagingengine\.com/i],
  },
  {
    id: "datadog",
    name: "Datadog",
    category: "CRM, Support & Analytics",
    confidence: "medium",
    patterns: [/datadog/i, /dd-verification=/i],
  },
  {
    id: "digitalocean",
    name: "DigitalOcean DNS",
    category: "DNS & Hosting",
    confidence: "high",
    patterns: [/ns\d\.digitalocean\.com/i],
  },
  {
    id: "linode-akamai",
    name: "Akamai / Linode",
    category: "DNS & Hosting",
    confidence: "high",
    patterns: [/ns\d\.linode\.com/i, /\.akamai(?:zed|hd)?\.net\b/i, /\.edgekey\.net\b/i],
  },
  {
    id: "godaddy",
    name: "GoDaddy / DomainControl",
    category: "DNS & Hosting",
    confidence: "high",
    patterns: [/\.domaincontrol\.com\b/i, /secureserver\.net\b/i],
  },
  {
    id: "namecheap",
    name: "Namecheap / Registrar-Servers",
    category: "DNS & Hosting",
    confidence: "high",
    patterns: [/\.registrar-servers\.com\b/i, /privateemail\.com/i],
  },
];

export function detectConnectedSaas(report: DnsQueryReport): SaasServiceMatch[] {
  const buckets = new Map<
    string,
    {
      sig: SignatureDef;
      evidence: Set<string>;
      recordTypes: Set<string>;
    }
  >();

  const recordSamples: { type: string; value: string }[] = [];
  for (const resolver of report.resolvers) {
    if (resolver.status !== "ok") continue;
    for (const rrSet of resolver.results) {
      for (const rec of rrSet.records) {
        recordSamples.push({ type: rrSet.record_type, value: rec.value });
      }
    }
  }

  if (report.security.spf.raw_record) {
    recordSamples.push({ type: "SPF", value: report.security.spf.raw_record });
  }
  for (const node of report.security.spf.lookup_tree) {
    recordSamples.push({ type: "SPF-Include", value: node.target });
    for (const child of node.children) {
      recordSamples.push({ type: "SPF-Include", value: child.target });
    }
  }
  if (report.security.dmarc.raw_record) {
    recordSamples.push({ type: "DMARC", value: report.security.dmarc.raw_record });
  }

  for (const sample of recordSamples) {
    for (const sig of SIGNATURES) {
      if (sig.types && !sig.types.includes(sample.type)) continue;
      if (sig.patterns.some((re) => re.test(sample.value))) {
        const existing = buckets.get(sig.id) ?? {
          sig,
          evidence: new Set<string>(),
          recordTypes: new Set<string>(),
        };
        existing.recordTypes.add(sample.type);
        const trimmed = sample.value.trim();
        existing.evidence.add(
          trimmed.length > 140 ? `${trimmed.slice(0, 137)}...` : trimmed,
        );
        buckets.set(sig.id, existing);
      }
    }
  }

  return Array.from(buckets.values())
    .map((b) => ({
      id: b.sig.id,
      name: b.sig.name,
      category: b.sig.category,
      confidence: b.sig.confidence,
      evidence: Array.from(b.evidence).slice(0, 6),
      recordTypes: Array.from(b.recordTypes),
    }))
    .sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
}
