# Contributing

Thanks for your interest in contributing to the Auth0 Marketplace! This guide explains how to add or update a listing in this repo.

Before you start, please read:

- [Auth0's General Contribution Guidelines](https://github.com/auth0/open-source-template/blob/master/GENERAL-CONTRIBUTING.md)
- [Auth0's Code of Conduct Guidelines](https://github.com/auth0/open-source-template/blob/master/CODE-OF-CONDUCT.md)

## Table of contents

- [What lives in this repo](#what-lives-in-this-repo)
  - [IDs](#ids)
- [Ownership](#ownership)
- [Using the generator](#using-the-generator)
- [Listing content](#listing-content)
  - [Categories](#categories)
  - [Field limits](#field-limits)
- [Contributing as a partner](#contributing-as-a-partner)
- [Contributing as a community member](#contributing-as-a-community-member)
- [Unpublishing a listing](#unpublishing-a-listing)
- [Pull request rules](#pull-request-rules)
- [Reporting issues](#reporting-issues)


## What lives in this repo

There are two kinds of listings:

- **Templates** are listings with code, such as Action templates. They live in `templates/<slug>/`.
- **Integrations** are listings without code, such as SSO, social connections, log streaming, SMS providers, enterprise connections, and guides. They live in `integrations/<type>/<slug>/`.

```
templates/
  <slug>/                     # manifest.yaml, code.js, README.md, media/
integrations/
  <type>/                     # sso, social-connections, log-streaming,
    <slug>/                   #   sms-providers, enterprise-connections, guides
                              # manifest.yaml, README.md, media/
                              # (+ recipe.yaml, fetchUserProfile.js for sso and social)
partners/handles.yml          # partner GitHub handles, requested as reviewers on PRs
schemas/                      # manifest schemas
scripts/                      # generator and validator
```

Each listing has its own folder, with its code, logo and images together. Every listing has a `manifest.yaml` that describes it. The `EXAMPLE-*` folders show a complete example for each type.

### IDs

Listings and partners have permanent IDs in `manifest.yaml`. They are set once and **never change**, even if you rename, move, or transfer the listing. The Marketplace and the Partner Portal rely on them.

| Field | Identifies | Set by |
| --- | --- | --- |
| `integration.id` | The listing itself | The generator, when you create the listing |
| `catalogId` | The listing's entry in the Marketplace catalog | The generator, when you create the listing |
| `partnerId` | The partner that owns the listing. It must exist in `partners/handles.yml` | You. Auth0 gives you this ID when it verifies your partner account |

Don't edit, reuse, or copy an ID from another listing. The validator fails the pull request if an ID changes.

## Ownership

Every listing has an `ownership` value in its `manifest.yaml`:

| `ownership` | Maintained by | Who approves a pull request |
| --- | --- | --- |
| `auth0` | Auth0. Built and actively maintained. | Auth0 |
| `partner` | A verified partner. Built and maintained by the partner. | The partner, then Auth0 |
| `community` | Contributed by the community, with no maintenance commitment from Auth0. | Auth0 |

**Auth0 reviews and approves every pull request** before it is merged. The review covers security, completeness, and format.

## Using the generator

Before you create a listing, make sure you have a working integration/template with Auth0.

Don't create listing folders by hand. Use the generator, which creates a new folder with all the files your listing type needs.

1. Install the dependencies from the root of this repo:

    ```sh
    npm install
    ```

2. Run the generator and follow the prompts:

    ```sh
    npm run new
    ```

    It asks what type of listing you are creating and creates the folder in the right place, for example `templates/<slug>/` or `integrations/sso/<slug>/`.

3. Fill in the generated files:
    - `manifest.yaml`: name, description, categories (1 to 3), `ownership`, and the other fields for your type. Use the matching `EXAMPLE-*` folder as a reference.
    - `README.md`: how to install and use the listing.
    - `code.js` (templates only): your code.
    - `logo.png` and any images in `media/`.

4. Check your work with the validator. This is the same check that runs on every pull request:

    ```sh
    npm run validate
    ```

    It checks the folder layout, the manifest schema, required files, unique slugs, that `featureType` matches the folder, and that `partnerId` is registered for partner listings.

## Listing content

The validator checks these rules on every pull request.

### Categories

Choose 1 to 3 categories from this list. Other values fail validation.

- Consent Management
- Identity Proofing
- Security
- Developer Tools
- IT & Business Applications
- Customer Success & Sales
- Communications
- Social Login
- Decentralized Identity
- Deployment
- SMS & MFA Providers
- Web3 and Blockchain

### Field limits

| Field | Limit |
| --- | --- |
| `name` | 25 characters max |
| `shortDescription` | 65 characters max |
| `description` | Markdown, up to 2 paragraphs, in non-technical language |
| `urlSlug` | Lowercase letters, numbers, and hyphens. Unique across the repo |
| `gallery` | None, or exactly 3 value propositions. Each has a title (about 40 characters) and a description (2 sentences max). Images are optional and go in `media/` |

## Contributing as a partner

Partners own and maintain their listings. To set this up:

1. **Create a partner account.** Sign up on the [Auth0 Marketplace Partner Portal](https://partners.marketplace.auth0.com) with your work email. Add your company details and the GitHub handles that are allowed to contribute on your behalf.
2. **Get verified.** Once Auth0 verifies your account, your partner ID is shown on your Profile page in the Partner Portal.
3. **Add yourself to `partners/handles.yml`.** Add your partner ID and GitHub handles to this file. You can do this in the same pull request as your listing, or in a separate one.
4. **Create your listing** with the generator (see [Using the generator](#using-the-generator)).
5. **Add your partner ID to the manifest.** Every partner listing needs a `partnerId`. In `manifest.yaml`, set:

    ```yaml
    ownership: partner
    partnerId: <your-partner-id>
    ```

    The validator fails if `partnerId` is missing or isn't listed in `partners/handles.yml`.

6. **Open a pull request.** Because you opened it from a registered handle, only Auth0 needs to approve it.

When someone else opens a pull request that changes your listing, GitHub asks your registered handles to review it. It can't be merged until you approve it, and then Auth0 approves it.

## Contributing as a community member

Anyone can contribute, no account needed.

1. **Fork this repo** and create a branch for your change.
2. **Create a new listing** with the generator (see [Using the generator](#using-the-generator)), or edit the files of an existing listing.
3. **For a new listing**, set `ownership: community` in `manifest.yaml`. Don't add a `partnerId`.
4. **Test it** in your own Auth0 tenant to make sure it works as expected.
5. **Run `npm run validate`** and fix any errors.
6. **Open a pull request.** Auth0 reviews it. If you changed a partner-owned listing, the partner must approve it too.

Community listings are reviewed and approved by Auth0, but Auth0 does not commit to maintaining them.

## Unpublishing a listing

To remove a listing from the Marketplace, don't delete its folder. Set `published: false` instead.

1. **Set the flag.** In the listing's `manifest.yaml`, add:

    ```yaml
    published: false
    ```

2. **Open a pull request** with this change and say why the listing is being unpublished.
3. **Partner approves.** For a partner-owned listing, the partner must approve the pull request.
4. **Auth0 reviews and approves.** Once Auth0 approves and merges it, the listing is removed from the Marketplace.

## Pull request rules

- Use a [conventional commit](https://www.conventionalcommits.org/en/v1.0.0/#examples) title, for example `feat: add example-sso integration`.
- Describe what changed and why.
- Never change an ID.
- Keep all files for a listing inside its own folder.

> [!WARNING]
>
> Pull requests that don't follow the expected folder structure or format are closed automatically.

## Reporting issues

To provide feedback or report a bug, [please raise an issue on our issue tracker](https://github.com/auth0/opensource-marketplace/issues).

Please do not report security vulnerabilities on the public GitHub issue tracker. The [Responsible Disclosure Program](https://auth0.com/whitehat) details the procedure for disclosing security issues.
