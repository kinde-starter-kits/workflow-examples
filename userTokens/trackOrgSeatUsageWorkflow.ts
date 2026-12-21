import {
    onUserTokenGeneratedEvent,
    WorkflowSettings,
    WorkflowTrigger,
    createKindeAPI,
    getEnvironmentVariable,
} from "@kinde/infrastructure";

/**
 * Workflow: Track Per-User (Seat-Based) Billing Usage in Kinde
 *
 * This workflow is designed for a standard B2B SaaS setup in Kinde, where:
 * - Organizations are billed per member (seat-based pricing)
 * - Billing is managed by organization administrators
 *
 * It runs on user token generation. Whenever a member of an organization signs in
 * (or refreshes their tokens), it counts the organization's current members and
 * reports that number to the 'user' metered feature as an `absolute` value.
 *
 * Why an absolute count instead of incrementing by 1 on signup:
 * - Plan-metered usage resets each billing cycle. An absolute count is re-reported
 *   in every cycle in which someone in the org signs in, so existing members keep
 *   being billed after renewal.
 * - It corrects itself. A failed run, a missed signup, or a removed member is fixed
 *   on the next successful run. (A `delta` can't subtract, because `meter_value`
 *   must be greater than zero.)
 * - It covers every way to join an org: org-code signup, allowed domains,
 *   admin invites, API-added and imported users, and the org creator.
 * - The org code comes from the token context, so it is an org the user is a
 *   confirmed member of. A visitor can't charge an org they don't belong to by
 *   passing its code in the sign-in URL.
 *
 * Prerequisites:
 * 1. Connect your Stripe account in the Kinde dashboard.
 * 2. Create and publish a per-user (seat-based) billing plan with a metered feature key 'user'.
 * 3. Assign the Billing Admin role to organization creators.
 * 4. Set up a Kinde M2M application with the following scopes:
 *   * read:organizations
 *   * read:organization_users
 *   * create:meter_usage
 * 5. Add the following environment variables in Kinde:
 *    * KINDE_WF_M2M_CLIENT_ID
 *    * KINDE_WF_M2M_CLIENT_SECRET (set as sensitive)
 *    * KINDE_WF_BILLING_PLAN_CODE (the plan code to track, e.g. "standard-organization-plan")
 *
 * Known limitations:
 *
 * 1. Usage is only reported when someone in the org generates tokens. If nobody
 *    in an org signs in during a billing cycle, no usage is reported for it in
 *    that cycle. Sign-ins to SAML applications don't fire this trigger, so they
 *    don't count as a run either.
 * 2. Every token generation, including token refreshes, lists the org's members
 *    and writes a new meter usage record. That costs several API calls per sign-in
 *    (more for orgs with over 100 members, because the list is paginated), which
 *    count toward your Management API rate limits.
 * 3. Every member is counted as a seat, including the org creator and members
 *    who have never signed in.
 * 4. Each trigger can only have one workflow. This workflow uses the token
 *    generation trigger, as do other examples in this folder (e.g.
 *    addBillingDetailsToTokensB2C.ts and customClaimsAccessTokenWorkflow.ts).
 *    To use more than one of them, merge their code into a single workflow.
 *
 * For billing you depend on, run the same count from a scheduled job outside of
 * Kinde workflows (e.g. a daily cron that calls the same two APIs for every org).
 * Use this workflow as a lightweight example, or alongside that job.
 *
 * For more details, see the Kinde B2B SaaS billing guide.
 */

interface BillingAgreement {
    plan_code: string;
    agreement_id: string;
    [k: string]: unknown;
}

interface Organization {
    code?: string;
    billing?: {
        agreements?: BillingAgreement[];
        [k: string]: unknown;
    };
    [k: string]: unknown;
}

interface OrganizationUsersResponse {
    organization_users?: unknown[];
    next_token?: string | null;
    [k: string]: unknown;
}

interface MeterUsageResponse {
    id?: string;
    [k: string]: unknown;
}

export const workflowSettings: WorkflowSettings = {
    id: "trackOrgSeatUsage",
    name: "Track Organization Seat Usage",
    // Billing errors must never block a user from signing in. The next run
    // reports the full count again, so a failure here corrects itself.
    failurePolicy: {
        action: "continue",
    },
    trigger: WorkflowTrigger.UserTokenGeneration,
    bindings: {
        "kinde.env": {},
        "kinde.fetch": {},
        url: {}, // Enables URLSearchParams in the workflow environment
    },
};

const BILLING_FEATURE_CODE = "user"; // Must match your metered feature key
const PAGE_SIZE = "100";

/**
 * Returns the error codes from a Kinde API error body (e.g. "FORBIDDEN"), so a
 * setup mistake like a missing M2M scope shows up in the workflow logs.
 * Kinde returns `errors` as either an array or a single object.
 */
function describeApiError(data: unknown): string {
    const errors = (data as { errors?: unknown } | undefined)?.errors;
    const list = Array.isArray(errors) ? errors : errors ? [errors] : [];
    const codes = list
        .map((err) => (err as { code?: string })?.code)
        .filter(Boolean);
    return codes.length ? ` (${codes.join(", ")})` : "";
}

/**
 * Token generation handler that reports an organization's current member count
 * as absolute metered usage for the 'user' feature.
 */
export default async function trackOrgSeatUsage(event: onUserTokenGeneratedEvent) {
    // Org the tokens are being issued for; empty when signing in without an org.
    const orgCode = event?.context?.organization?.code;
    if (!orgCode) {
        return;
    }

    // Check configuration before making any API calls
    const planCode = getEnvironmentVariable("KINDE_WF_BILLING_PLAN_CODE")?.value;
    if (!planCode) {
        throw new Error(
            "KINDE_WF_BILLING_PLAN_CODE environment variable is not set. " +
            "Set it to the billing plan code this workflow should track " +
            "(e.g. \"standard-organization-plan\")."
        );
    }

    const encodedOrgCode = encodeURIComponent(orgCode);
    const kindeAPI = await createKindeAPI(event);

    // Fetch organization details (including billing info).
    // Note: the Kinde API client does not throw on 4xx/5xx responses, it returns
    // the error body as `data`. Check the shape of each response instead.
    const { data: orgData } = await kindeAPI.get({
        endpoint: `organization?code=${encodedOrgCode}&expand=billing`,
    });
    const organization = orgData as Organization | undefined;

    if (!organization?.code) {
        throw new Error(`Could not fetch organization ${orgCode}${describeApiError(orgData)}`);
    }

    const agreement = organization.billing?.agreements?.find(
        (agr: BillingAgreement) => agr.plan_code === planCode
    );

    if (!agreement?.agreement_id) {
        console.info("Skipping seat usage update: organization not on tracked plan", { orgCode });
        return;
    }

    // Count the organization's members, following pagination
    let seats = 0;
    let nextToken: string | undefined;
    do {
        const query = new URLSearchParams({ page_size: PAGE_SIZE });
        if (nextToken) {
            query.set("next_token", nextToken);
        }

        const { data } = await kindeAPI.get({
            endpoint: `organizations/${encodedOrgCode}/users?${query.toString()}`,
        });
        const page = data as OrganizationUsersResponse | undefined;

        if (!Array.isArray(page?.organization_users)) {
            throw new Error(`Could not list users for organization ${orgCode}${describeApiError(data)}`);
        }

        seats += page.organization_users.length;
        nextToken = page.next_token || undefined;
    } while (nextToken);

    // The meter usage API rejects a meter_value of 0
    if (seats === 0) {
        return;
    }

    // Report the full seat count. The API expects string values.
    const { data: usageData } = await kindeAPI.post({
        endpoint: "billing/meter_usage",
        params: {
            customer_agreement_id: agreement.agreement_id,
            billing_feature_code: BILLING_FEATURE_CODE,
            meter_value: String(seats),
            meter_type_code: "absolute",
        },
    });
    const usage = usageData as MeterUsageResponse | undefined;

    if (!usage?.id) {
        throw new Error(`Seat usage was not recorded for organization ${orgCode}${describeApiError(usageData)}`);
    }

    console.info("Seat usage updated", { orgCode, seats });
}
