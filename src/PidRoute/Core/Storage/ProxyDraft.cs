namespace PidRoute.Core.Storage;

/// <summary>
/// The WebView receives a hasPassword flag, never a stored password. Only the native
/// settings snapshot can supply a retained secret. A proxy ID is not a destination:
/// a change of host, protocol, port or account needs an explicit credential decision.
/// </summary>
internal static class ProxyDraft
{
    internal static bool SameEndpointAndUser(ProxyServerConfig a, ProxyServerConfig b) =>
        a.Id == b.Id && a.Protocol == b.Protocol && a.Port == b.Port &&
        string.Equals(a.Host, b.Host, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.Username ?? "", b.Username ?? "", StringComparison.Ordinal);

    internal static bool SameConnection(ProxyServerConfig a, ProxyServerConfig b) =>
        SameEndpointAndUser(a, b) && a.Password == b.Password;

    internal static bool TryPrepare(ProxyServerConfig draft, ProxyServerConfig? saved, string? newPassword,
        bool clear, string language, out string? error)
    {
        draft.EncryptedPassword = null;
        draft.Password = null;
        draft.LastLatencyMs = null;
        draft.LastProbe = null;
        bool en = language == "en";
        if (string.IsNullOrWhiteSpace(draft.Host) || draft.Host.Any(char.IsWhiteSpace) ||
            draft.Host.Any(char.IsControl) || draft.Host.IndexOfAny(['/', '\\', '@', '#', '?']) >= 0 ||
            draft.Port is < 1 or > 65535 || !Enum.IsDefined(draft.Protocol))
        {
            error = en ? "Check the proxy protocol, host and port." : "请检查代理协议、主机地址和端口。";
            return false;
        }
        if (!clear && !string.IsNullOrEmpty(newPassword))
        {
            if (string.IsNullOrWhiteSpace(draft.Username))
            {
                error = en ? "Enter a username for this password." : "输入密码后还需填写用户名。";
                return false;
            }
            draft.Password = newPassword;
        }
        else if (!clear && saved?.HasPassword == true)
        {
            if (!SameEndpointAndUser(draft, saved))
            {
                error = en
                    ? "The proxy or account changed. Enter the password again or select Clear saved password."
                    : "节点地址、协议或账号已变更。请重新输入密码，或勾选「清除已存密码」。";
                return false;
            }
            draft.Password = saved.Password;
            draft.EncryptedPassword = saved.EncryptedPassword;
        }

        if (saved is not null && SameConnection(draft, saved))
        {
            draft.LastLatencyMs = saved.LastLatencyMs;
            draft.LastProbe = saved.LastProbe;
        }
        error = null;
        return true;
    }
}
