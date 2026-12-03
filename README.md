# Auth0 Marketplace

The Auth0 `opensource-marketplace` repo is the open source home for integrations listed on the [Auth0 Marketplace](https://marketplace.auth0.com). It holds the code for every type of integration, built by Auth0, our partners, and the community.

## Integrations

The [Auth0 Marketplace](https://marketplace.auth0.com) helps you find and add integrations that extend Auth0. This repo will hold the source for all of them.

- `templates/` holds items with code, such as Action templates.
- `integrations/` holds items without code, such as SSO, social connections, log streaming, SMS providers, enterprise connections, and guides.

Each item has its own folder with a `manifest.yaml`, a `README.md`, and its logo and images. Create new items with the generator (`npm run new`) and check them with `npm run validate`. The [Contribution Guide](./CONTRIBUTING.md) explains both.

## Partners

Partners own and maintain their integrations. Create an account on the [Auth0 Marketplace Partner Portal](https://partners.marketplace.auth0.com) to get started. See [Contributing as a partner](./CONTRIBUTING.md#contributing-as-a-partner).

## Community

Anyone can contribute, no account needed. Auth0 reviews every pull request, but does not maintain community items. See [Contributing as a community member](./CONTRIBUTING.md#contributing-as-a-community-member).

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
