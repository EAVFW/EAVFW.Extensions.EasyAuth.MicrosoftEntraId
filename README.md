# EAVFW.Extensions.EasyAuth.MicrosoftEntraId

Sign-in with Microsoft Entra ID for apps built with EAVFW. The app keeps its own users: Microsoft tells who the person
is, and the app decides if that person is a user.

## Add it to an app

Add the package to the project of the app, the one with `AddEAVFramework`:

```
dotnet add package EAVFW.Extensions.EasyAuth.MicrosoftEntraId
```

Add one line after `AddAuthentication`. It uses the `FindIdentity` that the app already has:

```csharp
using EAVFW.Extensions.EasyAuth.MicrosoftEntraId;

builder.AddAuthentication(options =>
    {
        options.FindIdentity = async request => /* the id of the user with request.Email, or null */;
    })
    .WithEAVSigninTicketStore<DynamicContext, Signin>()
    .AddMicrosoftSignIn();
```

Set `ClientId`, `ClientSecret` and `TenantId` below `EAVEasyAuth:MicrosoftEntraId`. An app without them starts as
before, and the sign-in answers `not_configured`.

| Address | What it does |
| --- | --- |
| `/.auth/login/MicrosoftEntraId?redirectUri=/orders` | Begins the sign-in. `redirectUri` is the page to return to. `email` can be added, and Microsoft suggests that account. |
| `/.auth/login/MicrosoftEntraId/callback` | Where Microsoft sends the answer. This is the redirect address of the app registration. |
| `/account/login?idp=MicrosoftEntraId` | Skips the login page and begins the sign-in. |
| `/.auth/logout?post_logout_redirect_uri=/` | Signs out of the app. The user is still signed in to Microsoft. |

## Settings

All settings are in the section `EAVEasyAuth:MicrosoftEntraId`. As environment variables they are written with two
underscores, such as `EAVEasyAuth__MicrosoftEntraId__ClientId`.

| Setting | Meaning |
| --- | --- |
| `ClientId` | The application (client) id of the app registration. |
| `ClientSecret` | The value of its client secret. Keep it in a secret store, not in `appsettings.json`. |
| `TenantId` | The id of your tenant. Only its users can sign in. |
| `Authority` | The full address of the tenant, in place of `TenantId`. For the tenant emulator or a national cloud, such as `https://login.microsoftonline.us/{tenant id}/v2.0`. |
| `AllowedTenants` | The ids of the tenants whose users can sign in. Needed when `TenantId` is `organizations` or `common`. |
| `Prompt` | `select_account` lets the user choose an account every time. Empty leaves it to Microsoft. |
| `GroupId` | The id of an Entra group. Only its members can sign in. |
| `AccessGroups` | Security groups that follow groups in Entra, see below. |
| `Scope` | `openid email profile` when it is not set. |
| `RequireHttpsMetadata` | `true` when it is not set. An address on this machine can always use http. |
| `LogTokenResponse` | Writes the tokens to the log. Only for finding an error, never in production. |

The code can set the same settings: `.AddMicrosoftSignIn(options => options.Prompt = "select_account")`.

## Local use with the tenant emulator

The [Microsoft tenant emulator](https://www.nuget.org/packages/Agentics.Extensions.Aspire.MicrosoftTenant) is a tenant
on your own machine with the users you give it. The sign-in page is a list of the users, without passwords. In the
AppHost:

```csharp
const string clientId = "00000000-0000-0000-0000-000000000002";
const string clientSecret = "local-only-secret";

var tenant = builder.AddMicrosoftTenant("example.test", "00000000-0000-0000-0000-000000000001", options => options.HostPort = 18765)
    .AddAppRegistration("my-app", clientId, clientSecret)
    .AddUser("ada@example.test", "Ada Example");

builder.AddProject<Projects.MyApp>("app")
    .WithEnvironment("EAVEasyAuth__MicrosoftEntraId__Authority", tenant.GetIssuer())
    .WithEnvironment("EAVEasyAuth__MicrosoftEntraId__ClientId", clientId)
    .WithEnvironment("EAVEasyAuth__MicrosoftEntraId__ClientSecret", clientSecret)
    .WaitFor(tenant);
```

The address is a part of every token, so the emulator needs a fixed `HostPort`. A user of the tenant can sign in when
the app has a user with the same mail address.

Open the app with https, or on `http://localhost` in a browser that keeps secure cookies there. Chrome, Edge and
Firefox do.

## A real app registration

1. Open [entra.microsoft.com](https://entra.microsoft.com), **App registrations**, **New registration**.
2. Give it a name and choose **Accounts in this organizational directory only**.
3. Below **Redirect URI** choose **Web** and write
   `https://your-app.example.com/.auth/login/MicrosoftEntraId/callback`. An app below a path has the path first:
   `https://example.com/crm/.auth/login/MicrosoftEntraId/callback`. Add one address for each environment. It must be the
   address that the user sees, and https.
4. On the **Overview** page, copy **Application (client) ID** to `ClientId` and **Directory (tenant) ID** to `TenantId`.
5. Open **Certificates & secrets**, **New client secret**. Copy the **Value** to `ClientSecret`. It is shown once. Note
   the day it expires: a new one is needed before then.
6. If not everybody in the organization should come in, open **Enterprise applications**, the app, **Properties**, and
   turn on **Assignment required**. Then add people below **Users and groups**.

No API permissions are needed beyond `openid`, `email` and `profile`. If your organization does not let users consent,
an administrator presses **Grant admin consent** below **API permissions** once.

Behind a proxy the app must know the address that the user sees. Use `UseForwardedHeaders` with `X-Forwarded-Proto` and
`X-Forwarded-Host`, before the endpoints. With more than one instance of the app, let them share the keys of
[data protection](https://learn.microsoft.com/aspnet/core/security/data-protection/configuration/overview), as the
sign-in cookie of the app needs too.

## How the user is found

`AddMicrosoftSignIn` asks `FindIdentity` with the mail address of the token, and then with the sign-in name in the tenant
(`preferred_username`). Each is tried as Microsoft writes it and in lower case. When the app answers with no id or an
empty one, the person is turned away.

A mail address says who a person is within one tenant. Another tenant can write the same address on another person. That
is why one tenant is the default, and why `organizations` and `common` need `AllowedTenants`.

An address can also be given to a new person. What never changes is the object id, the claim `oid`, together with the
tenant, the claim `tid`. When your users have a field for it, look there first:

```csharp
.AddMicrosoftSignIn(options => options.FindIdentityAsync = async (request, claims) =>
{
    var objectId = claims.First(claim => claim.Type == "oid").Value;
    var email = claims.FirstOrDefault(claim => claim.Type == "email")?.Value;
    // 1. The user with this object id.
    // 2. Else the user with this mail address and no object id yet. Save the object id on it.
    // 3. Else Guid.Empty: the person is turned away.
});
```

The claims are checked before the method is called. With `FindIdentityAsync` the app itself decides about people from
other tenants, so `AllowedTenants` is not demanded.

## Groups

`GroupId` lets only the members of one Entra group in. Security groups in the app can also follow groups in Entra. The
security group of the app then has the field `EntraIdGroupId` and the interface `IEntraIDSecurityGroup`:

```csharp
.AddMicrosoftSignIn<DynamicContext, Identity, SecurityGroup, SecurityGroupMember>()
```

```json
{ "EAVEasyAuth": { "MicrosoftEntraId": { "AccessGroups": { "Sales": "the object id of the group in Entra" } } } }
```

At every sign-in the user is added to the groups that follow Entra and removed from those the user has left. Groups
without an `EntraIdGroupId` are not changed. When no group follows Entra, nothing is read or written.

Both need the groups in the token: **Token configuration**, **Add groups claim**, and choose **Groups assigned to the
application**. With all groups, Microsoft leaves the claim out for a user in more than 200.

## When a sign-in fails

The user comes back to `/account/login` with `provider`, `error`, `error_subcode` and `error_message`. Show a text of
your own for the `error_subcode`. The details are in the log of the app.

| `error_subcode` | Why |
| --- | --- |
| `user_not_found` | The person is not a user of the app. |
| `cancelled` | The user cancelled, or did not accept the permissions. |
| `not_assigned` | The app demands assignment, and the user has none. |
| `tenant_not_allowed` | The tenant is not in `AllowedTenants`. |
| `user_access_group_missing` | The user is not in the group of `GroupId`. |
| `sign_in_expired` | More than 15 minutes went by, another browser began the sign-in, or the answer was used before. |
| `not_configured` | A setting is missing. The log names it. |
| `microsoft_unavailable` | Microsoft could not be reached. |
| `microsoft_error` | Microsoft refused, often because of a wrong secret or redirect address. |
| `token_invalid` | The token did not pass the checks. |
| `user_validation_failed` | The app failed while it looked for the user or its groups. |

## Apps with the earlier registration

`AddMicrosoftEntraIdEasyAuth` and its settings work as before. Two things to know:

- Set `TenantId` to the id of your tenant. Without it `common` is used, the log has a warning, and your
  `findIdentityAsync` decides who comes in.
- The package needs EAVFramework 6.0.0 or newer.

## Development

```
dotnet test
```

The tests with the emulator start a container and are inconclusive without docker.
