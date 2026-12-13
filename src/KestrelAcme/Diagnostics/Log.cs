using Microsoft.Extensions.Logging;

namespace KestrelAcme;

internal static partial class Log
{
    [LoggerMessage(1, LogLevel.Information, "Loaded the stored certificate for {Domains}, valid until {NotAfter:u}.")]
    public static partial void LoadedCertificate(ILogger logger, string domains, DateTimeOffset notAfter);

    [LoggerMessage(2, LogLevel.Information, "No stored certificate; one will be requested once the server has started.")]
    public static partial void NoStoredCertificate(ILogger logger);

    [LoggerMessage(3, LogLevel.Information, "Ignoring the stored certificate because {Reason}.")]
    public static partial void StoredCertificateIgnored(ILogger logger, string reason);

    [LoggerMessage(4, LogLevel.Warning, "The stored certificate could not be read; a new one will be requested.")]
    public static partial void StoredCertificateUnreadable(ILogger logger, Exception exception);

    [LoggerMessage(5, LogLevel.Information, "ACME account ready: {AccountUrl}.")]
    public static partial void AccountReady(ILogger logger, string accountUrl);

    [LoggerMessage(6, LogLevel.Information, "Ordering a certificate for {Domains} using {ChallengeType}.")]
    public static partial void Ordering(ILogger logger, string domains, string challengeType);

    [LoggerMessage(7, LogLevel.Information, "{Domain} validated with {ChallengeType}.")]
    public static partial void AuthorizationValid(ILogger logger, string domain, string challengeType);

    [LoggerMessage(8, LogLevel.Warning, "Order with {ChallengeType} failed: {Reason}")]
    public static partial void OrderFailed(ILogger logger, string challengeType, string reason);

    [LoggerMessage(9, LogLevel.Information, "Certificate issued for {Domains}, valid until {NotAfter:u} (took {Duration}).")]
    public static partial void Issued(ILogger logger, string domains, DateTimeOffset notAfter, TimeSpan duration);

    [LoggerMessage(10, LogLevel.Information, "Certificate renewal due at {RenewAt:u}; next check in {Wait}.")]
    public static partial void RenewalScheduled(ILogger logger, DateTimeOffset renewAt, TimeSpan wait);

    [LoggerMessage(11, LogLevel.Error, "Certificate issuance failed ({Failures} in a row); retrying in {RetryIn}.")]
    public static partial void RenewalFailed(ILogger logger, Exception exception, int failures, TimeSpan retryIn);

    [LoggerMessage(12, LogLevel.Debug, "Renewal information unavailable, using the default schedule: {Reason}")]
    public static partial void RenewalInfoUnavailable(ILogger logger, string reason);

    [LoggerMessage(13, LogLevel.Debug, "Nonce rejected by {Url} (attempt {Attempt}); retrying with a fresh one.")]
    public static partial void BadNonce(ILogger logger, Uri url, int attempt);

    [LoggerMessage(14, LogLevel.Debug, "Serving the TLS-ALPN-01 challenge certificate for {Domain}.")]
    public static partial void TlsAlpnChallengeServed(ILogger logger, string domain);

    [LoggerMessage(15, LogLevel.Debug, "Could not read the ClientHello on connection {ConnectionId}.")]
    public static partial void ClientHelloPeekFailed(ILogger logger, string connectionId, Exception exception);

    [LoggerMessage(16, LogLevel.Error, "The issued certificate could not be saved; it is served anyway and saving is retried at the next check.")]
    public static partial void StoreWriteFailed(ILogger logger, Exception exception);

    [LoggerMessage(17, LogLevel.Information, "Created DNS TXT record {Name}.")]
    public static partial void DnsRecordAdded(ILogger logger, string name);

    [LoggerMessage(18, LogLevel.Information, "Waiting {Delay} for the DNS records to propagate.")]
    public static partial void WaitingForDns(ILogger logger, TimeSpan delay);

    [LoggerMessage(19, LogLevel.Warning, "Could not remove a challenge response after the order.")]
    public static partial void CleanupFailed(ILogger logger, Exception exception);

    [LoggerMessage(20, LogLevel.Debug, "Another instance is ordering the certificate; looking again in {Wait}.")]
    public static partial void RenewalLocked(ILogger logger, TimeSpan wait);

    [LoggerMessage(21, LogLevel.Warning, "Could not release the renewal lock.")]
    public static partial void LockReleaseFailed(ILogger logger, Exception exception);

    [LoggerMessage(22, LogLevel.Warning, "Could not share a challenge answer through the store; other instances can't answer it.")]
    public static partial void ChallengeShareFailed(ILogger logger, Exception exception);

    [LoggerMessage(23, LogLevel.Debug, "Could not read the shared challenge answer {Key}.")]
    public static partial void ChallengeLookupFailed(ILogger logger, string key, Exception exception);

    [LoggerMessage(24, LogLevel.Warning, "Lost the Kubernetes lease {Path}; another replica may take over, so any order in progress is abandoned.")]
    public static partial void LeaseLost(ILogger logger, string path);

    [LoggerMessage(25, LogLevel.Warning, "Could not renew the Kubernetes lease {Path}; trying again.")]
    public static partial void LeaseRenewalFailed(ILogger logger, string path, Exception exception);

    [LoggerMessage(26, LogLevel.Information, "The certificate store {StoreType} has no IAcmeLock: fine for one instance, but several instances sharing it each order their own certificate. Register an IAcmeLock to coordinate them.")]
    public static partial void Uncoordinated(ILogger logger, string storeType);

    [LoggerMessage(27, LogLevel.Warning, "The certificate store could not be read; trying again at the first check.")]
    public static partial void StoreUnreadable(ILogger logger, Exception exception);

    [LoggerMessage(28, LogLevel.Debug, "Answering the HTTP-01 challenge for {Domain}.")]
    public static partial void Http01ChallengeServed(ILogger logger, string domain);

    [LoggerMessage(29, LogLevel.Information, "The domains changed to {Domains}; checking the certificate now.")]
    public static partial void DomainsChanged(ILogger logger, string domains);

    [LoggerMessage(30, LogLevel.Error, "The reloaded configuration is invalid and was ignored, the domains stay as they were: {Errors}")]
    public static partial void ReloadRejected(ILogger logger, string errors);

    [LoggerMessage(31, LogLevel.Information, "Imported LettuceEncrypt's {What} from {Path}.")]
    public static partial void LettuceEncryptImported(ILogger logger, string what, string path);

    [LoggerMessage(32, LogLevel.Warning, "Could not import LettuceEncrypt's {What} from {Path}.")]
    public static partial void LettuceEncryptImportFailed(ILogger logger, string what, string path, Exception exception);

    [LoggerMessage(33, LogLevel.Information, "The certificate authority refused to treat this order as a renewal ({Reason}); ordering without it.")]
    public static partial void ReplacesRefused(ILogger logger, string reason);

    [LoggerMessage(34, LogLevel.Warning, "The certificate authority offers no chain from '{Preferred}'; serving its default chain.")]
    public static partial void PreferredChainNotOffered(ILogger logger, string preferred);

    [LoggerMessage(35, LogLevel.Warning, "Revoked the certificate for {Domains} (reason: {Reason}); ordering a new one.")]
    public static partial void Revoked(ILogger logger, string domains, AcmeRevocationReason reason);

    [LoggerMessage(36, LogLevel.Information, "Renewal requested; ordering a new certificate now.")]
    public static partial void RenewalRequested(ILogger logger);

    [LoggerMessage(37, LogLevel.Error, "A handler of AcmeCertificates.Changed threw.")]
    public static partial void ChangedHandlerFailed(ILogger logger, Exception exception);

    [LoggerMessage(38, LogLevel.Information, "Ordering a certificate on demand for {Domain}.")]
    public static partial void OnDemandStarted(ILogger logger, string domain);

    [LoggerMessage(39, LogLevel.Debug, "The on-demand policy refused {Domain}.")]
    public static partial void OnDemandRefused(ILogger logger, string domain);

    [LoggerMessage(40, LogLevel.Error, "The on-demand policy threw for {Domain}; treating it as refused.")]
    public static partial void OnDemandPolicyFailed(ILogger logger, string domain, Exception exception);

    [LoggerMessage(41, LogLevel.Information, "No longer serving or renewing the certificate for {Domains}.")]
    public static partial void CertificateDropped(ILogger logger, string domains);
}
