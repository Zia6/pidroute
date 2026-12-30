using System.Text;

namespace PidRoute;

/// <summary>The app's only interactive document. Serve a fresh stream from the
/// installed assembly, without a writable runtime UI folder or external assets.</summary>
internal static class ClientPage
{
    internal const string Url = "https://pidroute.local/index.html";
    internal const string Headers =
        "Content-Type: text/html; charset=utf-8\r\n" +
        "Cache-Control: no-store\r\n" +
        "X-Content-Type-Options: nosniff\r\n" +
        "Content-Security-Policy: default-src 'none'; img-src data:; style-src 'unsafe-inline'; " +
        "script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

    internal static bool IsDocument(string? url) => string.Equals(url, Url, StringComparison.Ordinal);

    // Keep the source UI usable by the offline browser tests. Inline the exact same
    // assets in production so no additional URL needs permission to access the bridge.
    internal static Stream Open()
    {
        static string Read(string name)
        {
            using var resource = typeof(ClientPage).Assembly.GetManifestResourceStream($"PidRoute.UI.{name}")
                ?? throw new InvalidDataException($"Missing embedded interface resource {name}.");
            using var reader = new StreamReader(resource, Encoding.UTF8);
            return reader.ReadToEnd();
        }

        var html = Read("index.html");
        foreach (var name in new[] { "traffic", "route-checks", "rule-edits" })
            html = html.Replace($"<link rel=\"stylesheet\" href=\"{name}.css\">", $"<style>{Read(name + ".css")}</style>");
        foreach (var name in new[] { "traffic", "route-checks", "rule-edits", "proxy-probes" })
            html = html.Replace($"<script src=\"{name}.js\"></script>", $"<script>{Read(name + ".js")}</script>");
        return new MemoryStream(Encoding.UTF8.GetBytes(html), writable: false);
    }

    internal static bool CanOpenLink(string? link)
    {
        if (!Uri.TryCreate(link, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            !uri.IsDefaultPort || !string.IsNullOrEmpty(uri.UserInfo)) return false;

        string? root = uri.Host switch
        {
            "github.com" => "/Zia6/pidroute",
            "zia6.github.io" => "/pidroute",
            _ => null
        };
        return root is not null && (uri.AbsolutePath.Equals(root, StringComparison.OrdinalIgnoreCase) ||
            uri.AbsolutePath.StartsWith(root + "/", StringComparison.OrdinalIgnoreCase));
    }
}
