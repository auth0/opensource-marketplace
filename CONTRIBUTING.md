# Contributing

Thanks for your interest in contributing to the Auth0 Marketplace! This guide explains how to add or update an item in this repo.

Before you start, please read:

- [Auth0's General Contribution Guidelines](https://github.com/auth0/open-source-template/blob/master/GENERAL-CONTRIBUTING.md)
- [Auth0's Code of Conduct Guidelines](https://github.com/auth0/open-source-template/blob/master/CODE-OF-CONDUCT.md)

## What lives in this repo

There are two kinds of items:

- **Templates** are items with code, such as Action templates. They live in `templates/<slug>/`.
- **Integrations** are items without code, such as SSO, social connections, log streaming, SMS providers, enterprise connections, and guides. They live in `integrations/<type>/<slug>/`.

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

Each item has its own folder, with its code, logo and images together. Every item has a `manifest.yaml` that describes it. The `EXAMPLE-*` folders show a complete example for each type.

## Ownership

Every item has an `ownership` value in its `manifest.yaml`:

| `ownership` | Owned by | Who approves a pull request |
| --- | --- | --- |
| `auth0` | Auth0. Built and actively maintained by Auth0. | Auth0 |
| `partner` | A verified partner. Built and maintained by the partner. | The partner, then Auth0 |
| `community` | Auth0. Contributed by the community, with no maintenance commitment from Auth0. | Auth0 |

**Auth0 reviews and approves every pull request** before it is merged. The review covers security, completeness, and format.

## Using the generator

Don't create item folders by hand. Use the generator, which creates a new folder with all the files your item type needs.

1. Install the dependencies from the root of this repo:

    ```sh
    npm install
    ```

2. Run the generator and follow the prompts:

    ```sh
    npm run new
    ```

    It asks what type of item you are creating and creates the folder in the right place, for example `templates/<slug>/` or `integrations/sso/<slug>/`.

3. Fill in the generated files:
    - `manifest.yaml`: name, description, categories (1 to 3), `ownership`, and the other fields for your type. Use the matching `EXAMPLE-*` folder as a reference.
    - `README.md`: how to install and use the item.
    - `code.js` (templates only): your code.
    - `logo.png` and any images in `media/`.

4. Check your work with the validator. This is the same check that runs on every pull request:

    ```sh
    npm run validate
    ```

    It checks the folder layout, the manifest schema, required files, unique slugs, that `featureType` matches the folder, and that `partnerId` is registered for partner items.

## Contributing as a partner

Partners own and maintain their integrations. To set this up:

1. **Create a partner account.** Sign up on the [Auth0 Marketplace Partner Portal](https://partners.marketplace.auth0.com) with your work email. Add your company details and the GitHub handles that are allowed to contribute on your behalf.
2. **Get verified.** Once Auth0 verifies your account, you receive your partner ID. Auth0 adds your partner ID and GitHub handles to `partners/handles.yml`. This happens once, and only Auth0 can change this file.
3. **Create your integration** with the generator (see [Using the generator](#using-the-generator)).
4. **Add your partner ID to the manifest.** In `manifest.yaml`, set:

    ```yaml
    ownership: partner
    partnerId: <your-partner-id>
    ```

    The validator fails if `partnerId` is missing or isn't listed in `partners/handles.yml`.

5. **Open a pull request.** Because you opened it from a registered handle, only Auth0 needs to approve it.

When someone else opens a pull request that changes your integration, GitHub asks your registered handles to review it. It can't be merged until you approve it, and then Auth0 approves it.

## Contributing as a community member

Anyone can contribute, no account needed.

1. **Fork this repo** and create a branch for your change.
2. **Create a new item** with the generator (see [Using the generator](#using-the-generator)), or edit the files of an existing item.
3. **For a new item**, set `ownership: community` in `manifest.yaml`. Don't add a `partnerId`.
4. **Test it** in your own Auth0 tenant to make sure it works as expected.
5. **Run `npm run validate`** and fix any errors.
6. **Open a pull request.** Auth0 reviews it. If you changed a partner-owned integration, the partner must approve it too.

Community items are reviewed and approved by Auth0, but Auth0 does not commit to maintaining them.

## Pull request rules

- Use a [conventional commit](https://www.conventionalcommits.org/en/v1.0.0/#examples) title, for example `feat: add example-sso integration`.
- Describe what changed and why.
- Don't change an item's `id`. It must stay the same for the life of the item.
- Keep all files for an item inside its own folder.

> [!NOTE]
>
> Pull requests that don't follow the expected folder structure or format are closed automatically.

## Reporting issues

To provide feedback or report a bug, [please raise an issue on our issue tracker](https://github.com/auth0/opensource-marketplace/issues).

Please do not report security vulnerabilities on the public GitHub issue tracker. The [Responsible Disclosure Program](https://auth0.com/whitehat) details the procedure for disclosing security issues.
