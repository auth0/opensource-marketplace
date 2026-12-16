# Auth0 Marketplace

The `opensource-marketplace` repository is the open source home of the listings on the [Auth0 Marketplace](https://marketplace.auth0.com). It is the source of truth for every listing, whether built by Auth0, our partners, or the community.

## Table of Contents

- [Listings](#listings)
- [Ownership](#ownership)
- [Getting Started](#getting-started)
- [Partners](#partners)
- [Community](#community)
- [Feedback](#feedback)

## Listings

This repository contains two kinds of listings:

- `templates/` contains listings with code, such as Action templates.
- `integrations/` contains listings without code, such as SSO, social connections, log streaming, SMS providers, enterprise connections, and guides.

Each listing has its own folder with a `manifest.yaml`, a `README.md`, a logo, and any images.

## Ownership

Each listing is owned by Auth0, a partner, or the community. Auth0 reviews every pull request before it is merged. See [Ownership](./CONTRIBUTING.md#ownership) for details.

## Getting Started

Prerequisites: [Node.js](https://nodejs.org) 22 and npm.

```sh
npm install        # Install the dependencies
npm run new        # Create a new listing
npm run validate   # Check your changes
```

The [Contribution Guide](./CONTRIBUTING.md) explains each step.

## Partners

Partners own and maintain their listings. To get started, please create an account on the [Auth0 Marketplace Partner Portal](https://partners.marketplace.auth0.com). See [Contributing as a Partner](./CONTRIBUTING.md#contributing-as-a-partner).

## Community

Anyone may contribute, and no account is required. Auth0 reviews every pull request but does not maintain community listings. See [Contributing as a Community Member](./CONTRIBUTING.md#contributing-as-a-community-member).

## Feedback

We appreciate feedback and contribution to this repo! Before you get started, please see the following:

- [Contribution Guide](./CONTRIBUTING.md)
- [Auth0's General Contribution Guidelines](https://github.com/auth0/open-source-template/blob/master/GENERAL-CONTRIBUTING.md)
- [Auth0's Code of Conduct Guidelines](https://github.com/auth0/open-source-template/blob/master/CODE-OF-CONDUCT.md)

### Raise an issue

To provide feedback or report a bug, [please raise an issue on our issue tracker](https://github.com/auth0/opensource-marketplace/issues).

### Vulnerability Reporting

Please do not report security vulnerabilities on the public GitHub issue tracker. The [Responsible Disclosure Program](https://auth0.com/whitehat) details the procedure for disclosing security issues.

---

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="https://cdn.auth0.com/website/sdks/logos/auth0_light_mode.png" width="150">
    <source media="(prefers-color-scheme: dark)" srcset="https://cdn.auth0.com/website/sdks/logos/auth0_dark_mode.png" width="150">
    <img alt="Auth0 Logo" src="https://cdn.auth0.com/website/sdks/logos/auth0_light_mode.png" width="150">
  </picture>
</p>

<p align="center">Auth0 is an easy-to-implement, adaptable authentication and authorization platform.<br />To learn more, check out <a href="https://auth0.com/why-auth0">"Why Auth0?"</a></p>

<p align="center">This project is licensed under the Apache-2.0 license. See the <a href="./LICENSE">LICENSE file</a> for more info.</p>
