# Netra buyer resources

> **Free use:** the [Netra Free Use Addendum](../../NETRA-FREE-USE-ADDENDUM.md) allows a 60-day evaluation and up to 3 nodes, production included, with no order. The terms below apply beyond that.

Customer-facing Netra materials (Zyvor perspective visual system).

| Document | Formats | Description |
|----------|---------|-------------|
| **Buyers guide** | [Markdown](buyers-guide.md) | Evaluation narrative: who should buy, P0–P5 observe surfaces, how Netra works, checklist |
| **Product Perspective** | [PDF](../../website/static/sales/Zyvor-Netra-Product-Perspective.pdf) · [PPTX](../../website/static/sales/Zyvor-Netra-Product-Perspective.pptx) | Executive deck (Netra-only) including Surfaces / encrypted-traffic boards |
| **Product Brochure** | [PDF](../../website/static/sales/Zyvor-Netra-Product-Brochure.pdf) (17 pages, [source](brochure)) | How eBPF does it, a step-by-step traffic-drop scenario with diagrams (detect, capture the node's packets, contain), the newest kernel sensors, privacy boundaries, access and export, deploy/upgrade/HA and how it is tested, plus PacketWolf suite placement and a buying checklist |
| **Enterprise pricing** | [PDF](../../website/static/sales/Zyvor-Netra-Enterprise-Pricing.pdf) · [JPEG sheets](enterprise-pricing.md) (5 sheets, [source](enterprise-pricing), `build.sh` rebuilds the JPEGs and the PDF) | Packaging, editions, services, and ship plan. Production use beyond 3 nodes (see the [Free Use Addendum](https://github.com/zyvorai/zyvor-netra/blob/main/NETRA-FREE-USE-ADDENDUM.md)) needs a commercial license; a 30-day trial key is available for evaluation |

Technical depth for the same features: [`../p0-p5-surfaces.md`](../p0-p5-surfaces.md).

## Download on the web

- https://zyvorai.github.io/zyvor-netra/resources

The PDF and PPTX files are kept once, in [`website/static/sales/`](../../website/static/sales), which GitHub Pages
serves under `/sales/`. The buyers guide is also downloadable from Resources as `/sales/buyers-guide.md`
(keep `docs/sales/buyers-guide.md` and `website/static/sales/buyers-guide.md` in sync).

## Browse on GitHub

https://github.com/zyvorai/zyvor-netra/tree/main/docs/sales
