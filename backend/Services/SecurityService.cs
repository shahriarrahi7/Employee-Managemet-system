using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace HelloBuddy.Services;

public class SecurityService
{
    public const int PasswordIterations = 100_000;
    public const int SaltSize = 16;
    public const int HashSize = 32;

    public (string HashBase64, string SaltBase64) HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            iterations: PasswordIterations,
            hashAlgorithm: HashAlgorithmName.SHA256,
            outputLength: HashSize
        );
        return (Convert.ToBase64String(hash), Convert.ToBase64String(salt));
    }

    public bool VerifyPassword(string password, string storedHashBase64, string storedSaltBase64)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(storedHashBase64) || string.IsNullOrEmpty(storedSaltBase64))
            return false;

        try
        {
            var salt = Convert.FromBase64String(storedSaltBase64);
            var expected = Convert.FromBase64String(storedHashBase64);
            var actual = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password),
                salt,
                iterations: PasswordIterations,
                hashAlgorithm: HashAlgorithmName.SHA256,
                outputLength: expected.Length
            );
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
    }

    public string GenerateSecureToken(int numBytes = 32)
    {
        var bytes = RandomNumberGenerator.GetBytes(numBytes);
        return Convert.ToBase64String(bytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
    }

    public string HashToken(string rawToken)
    {
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(rawToken));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    public bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email)) return false;
        return Regex.IsMatch(email.Trim(), @"^[^@\s]+@[^@\s]+\.[^@\s]+$");
    }

    /// <summary>Validates password strength according to policy rules.</summary>
    public string? ValidatePasswordPolicy(string? password)
    {
        if (string.IsNullOrEmpty(password)) return "Password is required.";
        if (password.Length < 6) return "Password must be at least 6 characters long.";
        if (password.Length > 128) return "Password must be 128 characters or fewer.";
        if (!password.Any(char.IsLetter) || !password.Any(char.IsDigit))
            return "Password must contain at least one letter and one number.";
        return null;
    }

    public string EscapeCsvCell(object? value)
    {
        var s = value?.ToString() ?? string.Empty;
        if (s.Length > 0 && (s[0] is '=' or '+' or '-' or '@' or '\t' or '\r'))
            s = "'" + s;
        return $"\"{s.Replace("\"", "\"\"")}\"";
    }

    public string? CleanOptional(string? value, int maxLen = 255)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var trimmed = value.Trim();
        return trimmed.Length > maxLen ? trimmed[..maxLen] : trimmed;
    }

    public string GetClientIp(HttpContext http)
    {
        var forwarded = http.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(forwarded))
            return forwarded.Split(',')[0].Trim();
        return http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }
}
