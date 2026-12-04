/* global fetch -- provided by the Auth0 Actions Node.js runtime */
const crypto = require('crypto');

// app_metadata key holding the verification result for the user.
const RESULT_KEY = 'didit_idv';

// app_metadata key earlier versions used for pending logins; removed when seen.
const LEGACY_PENDING_KEY = 'didit_idv_pending';

// Allowed clock difference when checking the ID token's expiry.
const CLOCK_SKEW_SECONDS = 60;

const DEFAULT_IDV_BASE = 'https://apx.didit.me/auth/idv';

// The identity verification URLs Didit publishes. The client secret and the
// user's name are sent only to one of these.
const ALLOWED_IDV_BASES = [DEFAULT_IDV_BASE];

// Time all calls to Didit in one handler may take, kept well below the
// 20 seconds Auth0 gives an Action, so a slow answer still ends the login as
// configured instead of letting Auth0 stop the Action.
const DIDIT_DEADLINE_MS = 10000;

const OPTIONS = {
    DIDIT_VERIFY_WHEN: ['until_verified', 'first_login', 'app_required'],
    DIDIT_VERIFICATION_TYPE: ['full_kyc', 'kyc_aml', 'age_only'],
    DIDIT_ON_DECLINE: ['deny', 'flag'],
};

const STATUS = {
    VERIFIED: 'verified',
    DECLINED: 'declined',
    IN_REVIEW: 'in_review',
    NOT_COMPLETED: 'not_completed',
};

// Login denial reasons, sent to the application in `error_description`.
const DENY_REASON = {
    [STATUS.DECLINED]: 'didit_idv_declined',
    [STATUS.IN_REVIEW]: 'didit_idv_in_review',
    [STATUS.NOT_COMPLETED]: 'didit_idv_not_completed',
    CONFIGURATION: 'didit_idv_configuration_error',
    INTERACTION: 'didit_idv_interaction_required',
    UNAVAILABLE: 'didit_idv_unavailable',
};

const REVIEW_STATUSES = ['In Review', 'Resubmitted', 'Awaiting User'];

const nowInSeconds = () => Math.floor(Date.now() / 1000);

const base64url = (buffer) => Buffer.from(buffer).toString('base64url');

const decodeSegment = (segment) =>
    JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));

/**
 * Returns the URL without a trailing slash if it is one Didit publishes,
 * otherwise null, so credentials and names never go to another host.
 */
const parseIdvBase = (value) => {
    const normalized = String(value).trim().replace(/\/+$/, '');
    return ALLOWED_IDV_BASES.includes(normalized) ? normalized : null;
};

// Upstream template defaults start with this; they count as "not set".
const PLACEHOLDER_PREFIX = 'replace-with-';

/**
 * Reads a setting from the Action's configuration or, in Auth0's open-source
 * template layout where every setting is a secret, from its secrets.
 */
const setting = (event, name) => {
    const value = [event.configuration, event.secrets]
        .map((source) => (source || {})[name])
        .find(
            (candidate) =>
                candidate !== undefined &&
                candidate !== null &&
                candidate !== ''
        );
    if (
        value === undefined ||
        String(value).trim().startsWith(PLACEHOLDER_PREFIX)
    ) {
        return undefined;
    }
    return String(value).trim();
};

/**
 * Reads an option, using the default only when the option is not set. An
 * unknown value is reported in `invalid` and never mapped to a default.
 */
const option = (event, name, fallback, invalid) => {
    const value = setting(event, name);
    if (value === undefined) {
        return fallback;
    }
    if (!OPTIONS[name].includes(value)) {
        invalid.push(name);
    }
    return value;
};

/**
 * Reads DIDIT_FIRST_LOGIN_SINCE: users created at or after this date are asked
 * until they are verified. Returns the time in milliseconds, or undefined when
 * it is not set (the Action then uses Auth0's first-login count instead). A
 * value that is set but is not a date is a configuration error.
 */
const firstLoginSince = (event, invalid) => {
    const value = setting(event, 'DIDIT_FIRST_LOGIN_SINCE');
    if (value === undefined) {
        return undefined;
    }
    const time = Date.parse(value);
    if (Number.isNaN(time)) {
        invalid.push('DIDIT_FIRST_LOGIN_SINCE');
        return undefined;
    }
    return time;
};

const readSettings = (event) => {
    const invalid = [];
    const settings = {
        clientId: setting(event, 'DIDIT_CLIENT_ID'),
        clientSecret: setting(event, 'DIDIT_CLIENT_SECRET'),
        base: parseIdvBase(
            setting(event, 'DIDIT_IDV_BASE') || DEFAULT_IDV_BASE
        ),
        verifyWhen: option(
            event,
            'DIDIT_VERIFY_WHEN',
            'until_verified',
            invalid
        ),
        verificationType: option(
            event,
            'DIDIT_VERIFICATION_TYPE',
            'full_kyc',
            invalid
        ),
        // Any value other than "flag", including an invalid one, denies.
        denyOnFailure:
            option(event, 'DIDIT_ON_DECLINE', 'deny', invalid) !== 'flag',
    };
    if (settings.verifyWhen === 'first_login') {
        settings.firstLoginSince = firstLoginSince(event, invalid);
    }
    settings.invalid = invalid;
    return settings;
};

function isConfigured(settings) {
    return Boolean(settings.clientId && settings.clientSecret && settings.base);
}

/**
 * The settings a verification result depends on. A stored result counts only
 * while these are unchanged, so switching the client, the Didit URL or the
 * verification type asks users again.
 */
const policyOf = (settings) => ({
    issuer: settings.base,
    client_id: settings.clientId,
    verification_type: settings.verificationType,
});

/**
 * Derives this login's PKCE verifier and nonce from the Auth0 transaction ID
 * and the client secret. Each login gets its own values, nothing is stored
 * between the redirect and the return, and overlapping logins in several tabs
 * cannot overwrite each other. Without the client secret they cannot be guessed.
 */
const transactionSecrets = (event, settings) => {
    const transactionId = event.transaction && event.transaction.id;
    if (!transactionId) {
        return null;
    }
    const derive = (purpose) => {
        const input = `didit-idv:${purpose}:${settings.clientId}:${event.user.user_id}:${transactionId}`;
        return base64url(
            crypto
                .createHmac('sha256', settings.clientSecret)
                .update(input)
                .digest()
        );
    };
    return {
        verifier: `${derive('verifier')}${derive('verifier-2')}`,
        nonce: derive('nonce'),
    };
};

const redirectUri = (event) => `https://${event.request.hostname}/continue`;

const basicAuth = (settings) => {
    const credentials = Buffer.from(
        `${settings.clientId}:${settings.clientSecret}`
    );
    return `Basic ${credentials.toString('base64')}`;
};

const appRequiresVerification = (event) => {
    const metadata = (event.client && event.client.metadata) || {};
    return metadata.DIDIT_IDV_REQUIRED === 'true';
};

const storedResult = (event) => {
    const stored = (event.user.app_metadata || {})[RESULT_KEY];
    return stored && typeof stored === 'object' ? stored : {};
};

/**
 * The stored status, if it was produced under the current settings. This
 * holds for a status an administrator set by hand too: it must carry the
 * policy it was approved under.
 */
const currentStatus = (stored, settings) => {
    if (!stored.status) {
        return undefined;
    }
    const policy = stored.policy || {};
    const expected = policyOf(settings);
    const matches = Object.keys(expected).every(
        (key) => policy[key] === expected[key]
    );
    return matches ? stored.status : undefined;
};

// Auth0's own first-login signal.
const isFirstLogin = (event) =>
    Boolean(event.stats) && event.stats.logins_count === 1;

/**
 * Whether this login must save the first-login marker: "first login" mode
 * without DIDIT_FIRST_LOGIN_SINCE, at a first login, for a user not marked yet.
 */
function needsEnrolmentMarker(event, settings, stored) {
    return (
        settings.verifyWhen === 'first_login' &&
        settings.firstLoginSince === undefined &&
        !stored.enrolled_at &&
        isFirstLogin(event)
    );
}

/**
 * In "first login" mode, enrolled users must verify, at every login until they
 * are verified, in both deny and flag mode.
 *
 * With DIDIT_FIRST_LOGIN_SINCE, users created at or after that date are
 * enrolled. This depends only on the creation date, which every login sees the
 * same way, so overlapping or unfinished logins and a deleted result cannot
 * take a user out of scope.
 *
 * Without it, a user is enrolled at their first Auth0 login, and the Action
 * keeps `enrolled_at` in the stored result so later logins stay in scope.
 */
const isEnrolled = (event, settings, stored) => {
    if (settings.firstLoginSince === undefined) {
        return Boolean(stored.enrolled_at) || isFirstLogin(event);
    }
    const createdAt = Date.parse(event.user.created_at);
    // A user without a readable creation date is treated as new.
    return Number.isNaN(createdAt) || createdAt >= settings.firstLoginSince;
};

/**
 * Decides whether this login is in scope for identity verification.
 */
const isInScope = (event, settings, stored) => {
    if (settings.verifyWhen === 'app_required') {
        return appRequiresVerification(event);
    }

    if (settings.verifyWhen === 'first_login') {
        return isEnrolled(event, settings, stored);
    }

    return true;
};

const setStatusClaim = (api, status) => {
    api.idToken.setCustomClaim('https://didit.me/idv_status', status);
};

// When the user was enrolled by their first login, if they were.
const enrolledAt = (event, settings, stored) => {
    if (stored.enrolled_at) {
        return stored.enrolled_at;
    }
    return needsEnrolmentMarker(event, settings, stored)
        ? new Date().toISOString()
        : undefined;
};

/**
 * Saves the first-login marker before the user leaves for Didit, so a later
 * login still asks if this one is not finished.
 */
const markEnrolment = (api, event, settings, stored) => {
    if (needsEnrolmentMarker(event, settings, stored)) {
        api.user.setAppMetadata(RESULT_KEY, {
            ...stored,
            enrolled_at: new Date().toISOString(),
        });
    }
};

const recordResult = (api, event, settings, status, sessionId) => {
    const result = {
        status,
        session_id: sessionId || null,
        checked_at: new Date().toISOString(),
        policy: policyOf(settings),
    };
    const enrolled = enrolledAt(event, settings, storedResult(event));
    if (enrolled) {
        result.enrolled_at = enrolled;
    }
    api.user.setAppMetadata(RESULT_KEY, result);
};

/**
 * Ends a login whose verification did not pass, as the customer configured.
 */
const handleFailure = (api, settings, status, reason) => {
    if (settings.denyOnFailure) {
        api.access.deny(
            reason || DENY_REASON[status] || DENY_REASON[STATUS.NOT_COMPLETED]
        );
        return;
    }
    setStatusClaim(api, status);
};

const removeLegacyPending = (event, api) => {
    if ((event.user.app_metadata || {})[LEGACY_PENDING_KEY] !== undefined) {
        api.user.setAppMetadata(LEGACY_PENDING_KEY, null);
    }
};

const nameClaimsRequest = (event) => {
    const request = {
        id_token: {
            verified_claims: [
                {
                    verification: {
                        trust_framework: { value: 'IDV-DELEGATED' },
                    },
                    claims: {
                        given_name: {
                            value: event.user.given_name,
                            fuzzy: true,
                        },
                        family_name: {
                            value: event.user.family_name,
                            fuzzy: true,
                        },
                    },
                },
            ],
        },
    };
    return JSON.stringify(request);
};

/**
 * Fetches JSON from Didit before the handler's deadline, including reading the
 * body. Redirects are refused, so a request never leaves the allowed URL.
 */
const fetchJson = async (url, options, deadline) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
        throw new Error('Didit did not answer in time');
    }
    const controller = new AbortController();
    let timer;
    const timeout = new Promise((resolve, reject) => {
        timer = setTimeout(() => {
            controller.abort();
            reject(new Error('Didit did not answer in time'));
        }, remaining);
    });
    const request = async () => {
        const response = await fetch(url, {
            ...options,
            redirect: 'error',
            signal: controller.signal,
        });
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }
        return response.json();
    };
    try {
        return await Promise.race([request(), timeout]);
    } finally {
        clearTimeout(timer);
    }
};

const postForm = (url, settings, params, deadline) => {
    const options = {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Authorization: basicAuth(settings),
        },
        body: new URLSearchParams(params).toString(),
    };
    return fetchJson(url, options, deadline);
};

/**
 * Checks the RS256 signature of the ID token against Didit's JWKS, then its
 * issuer, audience, expiry and nonce. Returns the payload or throws.
 */
const verifyIdToken = async (idToken, settings, expectedNonce, deadline) => {
    const parts = String(idToken || '').split('.');
    if (parts.length !== 3) {
        throw new Error('malformed ID token');
    }

    const header = decodeSegment(parts[0]);
    if (header.alg !== 'RS256') {
        throw new Error(`unexpected ID token algorithm ${header.alg}`);
    }

    let keys;
    try {
        ({ keys = [] } = await fetchJson(
            `${settings.base}/jwks`,
            {},
            deadline
        ));
    } catch (error) {
        throw new Error(`JWKS request failed: ${error.message}`);
    }
    const jwk = keys.find(
        (key) => key.kty === 'RSA' && (!header.kid || key.kid === header.kid)
    );
    if (!jwk) {
        throw new Error('no matching signing key');
    }

    const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const signatureValid = crypto.verify(
        'RSA-SHA256',
        Buffer.from(`${parts[0]}.${parts[1]}`),
        publicKey,
        Buffer.from(parts[2], 'base64url')
    );
    if (!signatureValid) {
        throw new Error('invalid ID token signature');
    }

    const payload = decodeSegment(parts[1]);
    const audience = Array.isArray(payload.aud) ? payload.aud : [payload.aud];

    if (payload.iss !== settings.base) {
        throw new Error('unexpected ID token issuer');
    }
    // This client must be the only audience: no other audience is trusted.
    if (audience.length !== 1 || audience[0] !== settings.clientId) {
        throw new Error('unexpected ID token audience');
    }
    if (
        typeof payload.exp !== 'number' ||
        payload.exp + CLOCK_SKEW_SECONDS < nowInSeconds()
    ) {
        throw new Error('expired ID token');
    }
    if (payload.nonce !== expectedNonce) {
        throw new Error('unexpected ID token nonce');
    }

    return payload;
};

/**
 * Reads the verification outcome from the ID token. Didit's Auth0 profile
 * returns `verified_claims`; its OpenID Connect profile returns
 * `verification_status`. Both are accepted.
 */
const outcomeFromToken = (payload) => {
    if (Array.isArray(payload.verified_claims)) {
        const verification =
            (payload.verified_claims[0] || {}).verification || {};
        const verified =
            verification.trust_framework === 'IDV-DELEGATED' &&
            verification.assurance_level === 'VERIFIED';
        return {
            status: verified ? STATUS.VERIFIED : STATUS.DECLINED,
            sessionId: verification.verification_process,
        };
    }

    const sessionId = payload.verification_session_id;
    if (payload.verification_status === 'Approved') {
        return { status: STATUS.VERIFIED, sessionId };
    }
    if (REVIEW_STATUSES.includes(payload.verification_status)) {
        return { status: STATUS.IN_REVIEW, sessionId };
    }
    return { status: STATUS.DECLINED, sessionId };
};

/**
 * Handler that will be called during the execution of a PostLogin flow.
 *
 * --- AUTH0 ACTIONS TEMPLATE https://github.com/auth0/opensource-marketplace/blob/main/templates/didit-identity-verification-POST_LOGIN ---
 *
 * @param {Event} event - Details about the user and the context in which they are logging in.
 * @param {PostLoginAPI} api - Interface whose methods can be used to change the behavior of the login.
 */
exports.onExecutePostLogin = async (event, api) => {
    const settings = readSettings(event);
    const stored = storedResult(event);
    removeLegacyPending(event, api);

    // Applications that do not require verification get no claim at all.
    if (
        settings.verifyWhen === 'app_required' &&
        !appRequiresVerification(event)
    ) {
        return;
    }

    // Without valid options the Action cannot tell which logins are in scope.
    if (settings.invalid.length > 0) {
        console.log(
            `Didit identity verification has invalid settings: ${settings.invalid.join(', ')}.`
        );
        handleFailure(
            api,
            settings,
            STATUS.NOT_COMPLETED,
            DENY_REASON.CONFIGURATION
        );
        return;
    }

    const status = currentStatus(stored, settings);
    const inScope = isInScope(event, settings, stored);

    if (status === STATUS.VERIFIED) {
        setStatusClaim(api, STATUS.VERIFIED);
        return;
    }

    if (!inScope) {
        // Users outside "first login" enrolment are not asked; their stored
        // result, if any, is still reported.
        if (status) {
            setStatusClaim(api, status);
        }
        return;
    }

    markEnrolment(api, event, settings, stored);

    // From here on, a verification that cannot start is reported to the
    // application as not_completed for this login; the stored result is kept.
    if (!isConfigured(settings)) {
        console.log(
            'Didit identity verification is missing its client ID or client secret, or its URL is not a Didit identity verification URL.'
        );
        handleFailure(
            api,
            settings,
            STATUS.NOT_COMPLETED,
            DENY_REASON.CONFIGURATION
        );
        return;
    }

    // Logins that cannot show a page, such as refresh token exchanges.
    if (!api.redirect.canRedirect()) {
        handleFailure(
            api,
            settings,
            STATUS.NOT_COMPLETED,
            DENY_REASON.INTERACTION
        );
        return;
    }

    const secrets = transactionSecrets(event, settings);
    if (!secrets) {
        console.log(
            'Didit identity verification could not start: the login has no transaction ID.'
        );
        handleFailure(
            api,
            settings,
            STATUS.NOT_COMPLETED,
            DENY_REASON.UNAVAILABLE
        );
        return;
    }
    const { verifier, nonce } = secrets;
    const challenge = base64url(
        crypto.createHash('sha256').update(verifier).digest()
    );

    const params = {
        response_type: 'code',
        client_id: settings.clientId,
        redirect_uri: redirectUri(event),
        scope: 'openid profile identity_assurance',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        nonce,
    };

    if (
        settings.verificationType !== 'age_only' &&
        event.user.given_name &&
        event.user.family_name
    ) {
        // Match the document against the user's known name, so an approved
        // verification of a different person cannot mark this account verified.
        params.claims = nameClaimsRequest(event);
    }

    let requestUri;
    try {
        const deadline = Date.now() + DIDIT_DEADLINE_MS;
        ({ request_uri: requestUri } = await postForm(
            `${settings.base}/par`,
            settings,
            params,
            deadline
        ));
        if (!requestUri) {
            throw new Error('no request_uri in the response');
        }
    } catch (error) {
        console.log(
            `Didit identity verification could not start: ${error.message}`
        );
        handleFailure(
            api,
            settings,
            STATUS.NOT_COMPLETED,
            DENY_REASON.UNAVAILABLE
        );
        return;
    }

    api.redirect.sendUserTo(`${settings.base}/authorize`, {
        query: { request_uri: requestUri, client_id: settings.clientId },
    });
};

/**
 * Handler that will be invoked when this action is resuming after an external redirect.
 *
 * @param {Event} event - Details about the user and the context in which they are logging in.
 * @param {PostLoginAPI} api - Interface whose methods can be used to change the behavior of the login.
 */
exports.onContinuePostLogin = async (event, api) => {
    const settings = readSettings(event);
    const query = (event.request && event.request.query) || {};

    if (settings.invalid.length > 0 || !isConfigured(settings)) {
        console.log('Didit identity verification is not configured correctly.');
        handleFailure(
            api,
            settings,
            STATUS.NOT_COMPLETED,
            DENY_REASON.CONFIGURATION
        );
        return;
    }

    // An error parameter comes from the browser and is not signed: it ends this
    // login as configured but never changes the stored result.
    if (query.error) {
        const error = String(query.error).slice(0, 64);
        console.log(`Didit identity verification returned an error: ${error}`);
        const status =
            query.error === 'access_denied'
                ? STATUS.DECLINED
                : STATUS.NOT_COMPLETED;
        handleFailure(api, settings, status);
        return;
    }

    const secrets = transactionSecrets(event, settings);
    if (!query.code || !secrets) {
        console.log(
            'Didit identity verification returned without a code for this login.'
        );
        handleFailure(api, settings, STATUS.NOT_COMPLETED);
        return;
    }

    let outcome;
    try {
        // The code exchange and the key fetch share one deadline.
        const deadline = Date.now() + DIDIT_DEADLINE_MS;
        let idToken;
        try {
            ({ id_token: idToken } = await postForm(
                `${settings.base}/token`,
                settings,
                {
                    grant_type: 'authorization_code',
                    code: query.code,
                    code_verifier: secrets.verifier,
                    redirect_uri: redirectUri(event),
                },
                deadline
            ));
        } catch (error) {
            throw new Error(`token request failed: ${error.message}`);
        }
        const payload = await verifyIdToken(
            idToken,
            settings,
            secrets.nonce,
            deadline
        );
        outcome = outcomeFromToken(payload);
    } catch (error) {
        console.log(
            `Didit identity verification could not be confirmed: ${error.message}`
        );
        handleFailure(
            api,
            settings,
            STATUS.NOT_COMPLETED,
            DENY_REASON.UNAVAILABLE
        );
        return;
    }

    recordResult(api, event, settings, outcome.status, outcome.sessionId);

    if (outcome.status === STATUS.VERIFIED) {
        setStatusClaim(api, STATUS.VERIFIED);
        return;
    }

    handleFailure(api, settings, outcome.status);
};
