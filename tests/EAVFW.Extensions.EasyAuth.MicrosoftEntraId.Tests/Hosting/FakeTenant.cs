using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests.Hosting;

/// <summary>
/// A tenant that answers as Microsoft does, and that a test can make answer wrong. It takes the place of the network.
/// </summary>
public sealed class FakeTenant : HttpMessageHandler
{
    public const string Host = "https://login.example.test";
    public const string TenantId = "11111111-1111-1111-1111-111111111111";
    public const string OtherTenantId = "22222222-2222-2222-2222-222222222222";
    public const string ClientId = "33333333-3333-3333-3333-333333333333";
    public const string ClientSecret = "test-secret";
    public const string Email = "ada@example.test";
    public const string ObjectId = "44444444-4444-4444-4444-444444444444";

    private readonly Dictionary<string, IDictionary<string, string>> codes = [];

    /// <summary>The key that tokens are signed with.</summary>
    public RsaSecurityKey Key { get; set; } = NewKey("key-1");

    /// <summary>The keys in the key document. A key can name the issuer it belongs to.</summary>
    public List<(RsaSecurityKey Key, string? Issuer)> PublishedKeys { get; } = [];

    /// <summary>The issuer in the discovery document.</summary>
    public string Issuer { get; set; } = $"{Host}/{TenantId}/v2.0";

    /// <summary>Changes the claims of the next tokens; null removes a claim.</summary>
    public Dictionary<string, object?> Claims { get; } = [];

    /// <summary>Makes the token itself, in place of a signed one with <see cref="Claims"/>.</summary>
    public Func<Dictionary<string, object>, string>? MakeToken { get; set; }

    /// <summary>Answers a request before the tenant does.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage?>? Intercept { get; set; }

    public FakeTenant() => PublishedKeys.Add((Key, null));

    public static RsaSecurityKey NewKey(string id) => new(RSA.Create(2048)) { KeyId = id };

    /// <summary>The user signs in at the address the app sent the browser to. The fields go back to the app.</summary>
    public Dictionary<string, string> SignIn(Uri authorize)
    {
        var query = QueryHelpers.ParseQuery(authorize.Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());
        var code = Guid.NewGuid().ToString("N");
        codes[code] = query;
        return new() { ["code"] = code, ["state"] = query["state"] };
    }

    public string Sign(Dictionary<string, object> claims, SigningCredentials? credentials = null) =>
        new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(
            JsonSerializer.Serialize(claims), credentials ?? new SigningCredentials(Key, SecurityAlgorithms.RsaSha256));

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (Intercept?.Invoke(request) is { } answer)
            return answer;

        return request.RequestUri!.AbsolutePath.Split('/')[^1] switch
        {
            "openid-configuration" => Json(new
            {
                issuer = Issuer,
                authorization_endpoint = $"{Host}/{TenantId}/oauth2/v2.0/authorize",
                token_endpoint = $"{Host}/{TenantId}/oauth2/v2.0/token",
                jwks_uri = $"{Host}/{TenantId}/discovery/v2.0/keys",
            }),
            "keys" => Json(new { keys = PublishedKeys.Select(published => Describe(published.Key, published.Issuer)) }),
            "token" => Exchange(QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken))
                .ToDictionary(pair => pair.Key, pair => pair.Value.ToString())),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        };
    }

    public static HttpResponseMessage Json(object body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };

    private HttpResponseMessage Exchange(Dictionary<string, string> form)
    {
        var challenge = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(form.GetValueOrDefault("code_verifier", ""))));
        if (!codes.Remove(form["code"], out var begun)
            || begun["code_challenge"] != challenge
            || begun["code_challenge_method"] != "S256"
            || begun["redirect_uri"] != form["redirect_uri"]
            || form["client_id"] != ClientId
            || form["client_secret"] != ClientSecret)
            return Json(new { error = "invalid_grant", error_description = "AADSTS70008: refused" }, HttpStatusCode.BadRequest);

        var now = DateTimeOffset.UtcNow;
        var claims = new Dictionary<string, object>
        {
            ["iss"] = $"{Host}/{TenantId}/v2.0",
            ["aud"] = ClientId,
            ["sub"] = "pairwise-subject",
            ["oid"] = ObjectId,
            ["tid"] = TenantId,
            ["email"] = Email,
            ["preferred_username"] = Email,
            ["nonce"] = begun["nonce"],
            ["iat"] = now.ToUnixTimeSeconds(),
            ["nbf"] = now.ToUnixTimeSeconds(),
            ["exp"] = now.AddHours(1).ToUnixTimeSeconds(),
        };
        foreach (var (name, value) in Claims)
            if (value == null)
                claims.Remove(name);
            else
                claims[name] = value;

        return Json(new { token_type = "Bearer", expires_in = 3600, access_token = "opaque", id_token = MakeToken?.Invoke(claims) ?? Sign(claims) });
    }

    private static Dictionary<string, string> Describe(RsaSecurityKey key, string? issuer)
    {
        var parameters = key.Rsa.ExportParameters(false);
        var described = new Dictionary<string, string>
        {
            ["kty"] = "RSA",
            ["use"] = "sig",
            ["kid"] = key.KeyId,
            ["n"] = WebEncoders.Base64UrlEncode(parameters.Modulus!),
            ["e"] = WebEncoders.Base64UrlEncode(parameters.Exponent!),
        };
        if (issuer != null)
            described["issuer"] = issuer;
        return described;
    }
}
