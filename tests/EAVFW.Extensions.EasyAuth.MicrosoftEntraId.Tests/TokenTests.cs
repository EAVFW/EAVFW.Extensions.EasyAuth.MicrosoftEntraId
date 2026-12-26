using EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests.Hosting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests;

/// <summary>Each way a token can be wrong ends on the login page.</summary>
[TestClass]
public class TokenTests
{
    private readonly FakeTenant tenant = new();

    private async Task AssertRefusedAsync(string reason, SignInAppOptions? options = null)
    {
        await using var app = await SignInApp.StartAsync(tenant, options);
        var browser = app.OpenBrowser();

        await browser.AssertRefusedAsync(await browser.SignInAsync(tenant), "server_error", "token_invalid");
        StringAssert.Contains(app.Log.Text, reason);
    }

    [TestMethod]
    public async Task ASignatureFromAnotherKeyIsRefused()
    {
        tenant.Key = FakeTenant.NewKey("key-1");
        await AssertRefusedAsync("IDX10511");
    }

    [TestMethod]
    public async Task AKeyTheTenantDoesNotHaveIsRefused()
    {
        tenant.Key = FakeTenant.NewKey("key-2");
        await AssertRefusedAsync("IDX10503");
    }

    [TestMethod]
    public async Task AChangedTokenIsRefused()
    {
        tenant.MakeToken = claims =>
        {
            var parts = tenant.Sign(claims).Split('.');
            claims["email"] = "grace@example.test";
            return $"{parts[0]}.{tenant.Sign(claims).Split('.')[1]}.{parts[2]}";
        };
        await AssertRefusedAsync("IDX10511");
    }

    [TestMethod]
    public async Task ATokenWithoutSignatureIsRefused()
    {
        tenant.MakeToken = claims =>
            $"{WebEncoders.Base64UrlEncode("""{"alg":"none","typ":"JWT"}"""u8)}.{tenant.Sign(claims).Split('.')[1]}.";
        await AssertRefusedAsync("IDX10504");
    }

    [TestMethod]
    public async Task ATokenSignedWithTheClientSecretIsRefused()
    {
        var secret = new SymmetricSecurityKey(new byte[32]) { KeyId = "key-1" };
        tenant.MakeToken = claims => tenant.Sign(claims, new SigningCredentials(secret, SecurityAlgorithms.HmacSha256));
        await AssertRefusedAsync("IDX105");
    }

    [TestMethod]
    public async Task ATokenThatIsNoTokenIsRefused()
    {
        tenant.MakeToken = _ => "not-a-token";
        await AssertRefusedAsync("not valid");
    }

    [TestMethod]
    [DataRow("https://other.example.test/11111111-1111-1111-1111-111111111111/v2.0")]
    [DataRow("https://login.example.test/22222222-2222-2222-2222-222222222222/v2.0")]
    [DataRow(null)]
    public async Task AnotherIssuerIsRefused(string? issuer)
    {
        tenant.Claims["iss"] = issuer;
        await AssertRefusedAsync("issuer");
    }

    [TestMethod]
    [DataRow("66666666-6666-6666-6666-666666666666")]
    [DataRow(null)]
    public async Task ATokenForAnotherAppIsRefused(string? audience)
    {
        tenant.Claims["aud"] = audience;
        await AssertRefusedAsync("udience");
    }

    [TestMethod]
    public async Task AnExpiredTokenIsRefused()
    {
        tenant.Claims["nbf"] = DateTimeOffset.UtcNow.AddHours(-2).ToUnixTimeSeconds();
        tenant.Claims["exp"] = DateTimeOffset.UtcNow.AddHours(-1).ToUnixTimeSeconds();
        await AssertRefusedAsync("IDX10223");
    }

    [TestMethod]
    public async Task ATokenWithoutExpiryIsRefused()
    {
        tenant.Claims["exp"] = null;
        await AssertRefusedAsync("IDX10225");
    }

    [TestMethod]
    public async Task ATokenThatIsNotYetValidIsRefused()
    {
        tenant.Claims["nbf"] = DateTimeOffset.UtcNow.AddMinutes(30).ToUnixTimeSeconds();
        await AssertRefusedAsync("IDX10222");
    }

    [TestMethod]
    [DataRow("the-nonce-of-another-sign-in")]
    [DataRow(null)]
    public async Task ATokenFromAnotherSignInIsRefused(string? nonce)
    {
        tenant.Claims["nonce"] = nonce;
        await AssertRefusedAsync("nonce");
    }

    [TestMethod]
    public async Task AKeyThatTheTenantTakesIntoUseLaterIsFound()
    {
        await using var app = await SignInApp.StartAsync(tenant);
        Assert.AreEqual("https://app.example.test/app", await app.OpenBrowser().SignInAsync(tenant));

        tenant.Key = FakeTenant.NewKey("key-2");
        tenant.PublishedKeys.Add((tenant.Key, null));

        Assert.AreEqual("https://app.example.test/app", await app.OpenBrowser().SignInAsync(tenant));
    }
}
