using System.Net;
using EAVFramework;
using EAVFramework.Configuration;
using EAVFramework.Extensions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EAVFW.Extensions.EasyAuth.MicrosoftEntraId.Tests.Hosting;

/// <summary>What a test changes in the app.</summary>
public sealed class SignInAppOptions
{
    public string Address { get; init; } = "https://app.example.test";

    public string PathBase { get; init; } = "/app";

    /// <summary>The settings below EAVEasyAuth:MicrosoftEntraId, on top of a working set. Null removes one.</summary>
    public Dictionary<string, string?> Settings { get; init; } = [];

    /// <summary>The users of the app by mail address, compared with case as some databases do.</summary>
    public Dictionary<string, Guid> Users { get; init; } = new(StringComparer.Ordinal) { [FakeTenant.Email] = SignInApp.UserId };

    public Action<AuthenticatedEAVFrameworkBuilder> Register { get; init; } = builder => builder.AddMicrosoftSignIn();

    public Action<IServiceCollection> Services { get; init; } = _ => { };

    /// <summary>The network of the app; without it the app uses the real one.</summary>
    public HttpMessageHandler? Network { get; init; }
}

/// <summary>An app with Microsoft sign-in on a test server, and the ways a browser talks to it.</summary>
public sealed class SignInApp(IHost host, string pathBase) : IAsyncDisposable
{
    public static readonly Guid UserId = Guid.Parse("55555555-5555-5555-5555-555555555555");

    public const string Start = "/.auth/login/MicrosoftEntraId";
    public const string Callback = $"{Start}/callback";

    public IServiceProvider Services => host.Services;

    public LogLines Log => host.Services.GetRequiredService<LogLines>();

    public static async Task<SignInApp> StartAsync(FakeTenant tenant, SignInAppOptions? options = null)
    {
        options ??= new();
        return await StartAsync(new SignInAppOptions
        {
            Address = options.Address,
            PathBase = options.PathBase,
            Users = options.Users,
            Register = options.Register,
            Services = options.Services,
            Network = tenant,
            Settings = new Dictionary<string, string?>
            {
                ["ClientId"] = FakeTenant.ClientId,
                ["ClientSecret"] = FakeTenant.ClientSecret,
                ["Authority"] = $"{FakeTenant.Host}/{FakeTenant.TenantId}/v2.0",
            }.Concat(options.Settings).GroupBy(pair => pair.Key).ToDictionary(group => group.Key, group => group.Last().Value),
        });
    }

    public static async Task<SignInApp> StartAsync(SignInAppOptions options)
    {
        var host = await new HostBuilder()
            .ConfigureAppConfiguration(configuration => configuration.AddInMemoryCollection(options.Settings
                .Where(setting => setting.Value != null)
                .Select(setting => KeyValuePair.Create($"{MicrosoftEntraIdEasyAuthOptions.SectionName}:{setting.Key}", setting.Value))))
            .ConfigureWebHost(web => web
                .UseTestServer(server => server.BaseAddress = new Uri(options.Address))
                .ConfigureServices(services =>
                {
                    var log = new LogLines();
                    services.AddSingleton(log);
                    services.AddLogging(logging => logging.AddProvider(log));
                    services.AddRouting();
                    services.AddSingleton<IDataProtectionProvider, EphemeralDataProtectionProvider>();
                    options.Services(services);
                    options.Register(services.AddEAVFramework<DynamicContext>().AddAuthentication(authentication =>
                        authentication.FindIdentity = request => Task.FromResult<Guid?>(
                            options.Users.TryGetValue(request.Email ?? "", out var id) ? id : null)));
                    services.AddSingleton<IEAVFrameworkTicketStore, NoTicketStore>();
                    if (options.Network != null)
                        services.AddHttpClient("MicrosoftEntraId").ConfigurePrimaryHttpMessageHandler(() => new Shared(options.Network));
                })
                .Configure(app => app
                    .UseForwardedHeaders(Proxy())
                    .UsePathBase(options.PathBase)
                    .UseRouting()
                    .UseEndpoints(endpoints => endpoints.AddEasyAuth())))
            .StartAsync();
        return new SignInApp(host, options.PathBase);
    }

    public Browser OpenBrowser() => new(host.GetTestClient(), pathBase);

    public async ValueTask DisposeAsync()
    {
        await host.StopAsync();
        host.Dispose();
    }

    private static ForwardedHeadersOptions Proxy()
    {
        var proxy = new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.All };
        proxy.KnownProxies.Clear();
#pragma warning disable ASPDEPR005 // The new name is not in .NET 8.
        proxy.KnownNetworks.Clear();
#pragma warning restore ASPDEPR005
        return proxy;
    }

    /// <summary>The client factory disposes its handlers; the tenant lives as long as the test.</summary>
    private sealed class Shared(HttpMessageHandler inner) : HttpMessageHandler
    {
        private readonly HttpMessageInvoker invoker = new(inner, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            invoker.SendAsync(request, cancellationToken);
    }

    /// <summary>The sign-in keeps nothing in the database, so a call here fails the test.</summary>
    private sealed class NoTicketStore : IEAVFrameworkTicketStore
    {
        public Task<TicketInformation> GetTicketInfoAsync(UnPersistTicketReuqest request) => throw new AssertFailedException("The ticket store was read.");

        public Task PersistTicketAsync(PersistTicketRequest request) => throw new AssertFailedException("The ticket store was written.");
    }
}

/// <summary>A browser with cookies of its own.</summary>
public sealed class Browser(HttpClient client, string pathBase)
{
    private readonly CookieContainer cookies = new();

    /// <summary>The Set-Cookie headers of the last answer.</summary>
    public IReadOnlyList<string> LastCookies { get; private set; } = [];

    public Dictionary<string, string> Headers { get; } = [];

    public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string address, IDictionary<string, string>? form = null)
    {
        var uri = new Uri(client.BaseAddress!, address.StartsWith('/') ? pathBase + address : address);
        using var request = new HttpRequestMessage(method, uri);
        if (form != null)
            request.Content = new FormUrlEncodedContent(form);
        foreach (var (name, value) in Headers)
            request.Headers.Add(name, value);
        // A browser sends secure cookies to localhost without https too, and CookieContainer does not.
        var site = uri.IsLoopback ? new UriBuilder(uri) { Scheme = "https", Port = 443 }.Uri : uri;
        if (cookies.GetCookieHeader(site) is { Length: > 0 } header)
            request.Headers.Add("Cookie", header);

        var response = await client.SendAsync(request);
        LastCookies = response.Headers.TryGetValues("Set-Cookie", out var values) ? values.ToList() : [];
        foreach (var value in LastCookies)
            cookies.SetCookies(site, value);
        return response;
    }

    public async Task<string> LocationAfterAsync(HttpMethod method, string address, IDictionary<string, string>? form = null)
    {
        using var response = await SendAsync(method, address, form);
        Assert.AreEqual(HttpStatusCode.Redirect, response.StatusCode, await response.Content.ReadAsStringAsync());
        return response.Headers.Location!.OriginalString;
    }

    /// <summary>Begins a sign-in and returns the address of Microsoft that the browser is sent to.</summary>
    public async Task<Uri> BeginAsync(string query = "") => new(await LocationAfterAsync(HttpMethod.Get, SignInApp.Start + query));

    /// <summary>Brings the answer of Microsoft to the app and follows the app to the end.</summary>
    public async Task<string> AnswerAsync(IDictionary<string, string> form)
    {
        var location = await LocationAfterAsync(HttpMethod.Post, SignInApp.Callback, form);
        return location.Contains("/account/login/callback") ? await LocationAfterAsync(HttpMethod.Get, new Uri(client.BaseAddress!, location).AbsoluteUri) : location;
    }

    public async Task<string> SignInAsync(FakeTenant tenant, string query = "") => await AnswerAsync(tenant.SignIn(await BeginAsync(query)));

    public async Task<string?> UserAsync()
    {
        using var response = await SendAsync(HttpMethod.Get, "/.auth/me");
        return response.IsSuccessStatusCode ? await response.Content.ReadAsStringAsync() : null;
    }

    public async Task AssertRefusedAsync(string location, string error, string subCode)
    {
        var query = QueryHelpers.ParseQuery(new Uri(new Uri("https://any.example.test"), location).Query);
        StringAssert.StartsWith(location, $"{pathBase}/account/login?");
        Assert.AreEqual("MicrosoftEntraId", query["provider"].ToString());
        Assert.AreEqual((error, subCode), (query["error"].ToString(), query["error_subcode"].ToString()));
        Assert.AreNotEqual("", query["error_message"].ToString());
        Assert.IsNull(await UserAsync(), "The user is signed in.");
    }
}

/// <summary>Keeps what the app logs.</summary>
public sealed class LogLines : ILoggerProvider, ILogger
{
    private readonly List<string> lines = [];

    public string Text
    {
        get
        {
            lock (lines)
                return string.Join(Environment.NewLine, lines);
        }
    }

    public ILogger CreateLogger(string categoryName) => this;

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        lock (lines)
            lines.Add($"{logLevel}: {formatter(state, exception)} {exception?.Message}");
    }

    public void Dispose() { }
}
