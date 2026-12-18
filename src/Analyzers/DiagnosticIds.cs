using Microsoft.CodeAnalysis;

namespace Vektor.Analyzers
{
    internal static class Descriptors
    {
        private const string Category = "Security";
        private static string Help(string id) => $"https://github.com/tonyjoanes/vecktor/blob/main/docs/rules/{id}.md";

        public static readonly DiagnosticDescriptor MissingAuthorization = new DiagnosticDescriptor(
            "SEC001", "Endpoint has no explicit authorization policy",
            "Action '{0}' has no [Authorize] or [AllowAnonymous]; add one explicitly",
            Category, DiagnosticSeverity.Info, true,
            "Controller actions should declare authorization intent explicitly.", Help("SEC001"));

        public static readonly DiagnosticDescriptor InsecureTypeNameHandling = new DiagnosticDescriptor(
            "SEC002", "Insecure JSON TypeNameHandling",
            "TypeNameHandling other than None allows type-injection deserialization attacks",
            Category, DiagnosticSeverity.Warning, true,
            "Newtonsoft.Json TypeNameHandling values other than None can lead to remote code execution.", Help("SEC002"));

        public static readonly DiagnosticDescriptor SqlInjection = new DiagnosticDescriptor(
            "SEC003", "Raw SQL built from interpolated or concatenated string",
            "'{0}' receives a dynamically built SQL string; use parameters instead",
            Category, DiagnosticSeverity.Warning, true,
            "Interpolating or concatenating values into raw SQL enables SQL injection.", Help("SEC003"));

        public static readonly DiagnosticDescriptor WeakRandom = new DiagnosticDescriptor(
            "SEC004", "Weak System.Random in security context",
            "System.Random is not cryptographically secure; use RandomNumberGenerator here",
            Category, DiagnosticSeverity.Warning, true,
            "System.Random is predictable and must not generate tokens, keys, salts or passwords.", Help("SEC004"));

        public static readonly DiagnosticDescriptor HardcodedSecret = new DiagnosticDescriptor(
            "SEC005", "Hardcoded secret or connection string",
            "'{0}' looks like a hardcoded secret; load it from configuration or a secret store",
            Category, DiagnosticSeverity.Warning, true,
            "Secrets committed to source control are exposed to anyone with repository access.", Help("SEC005"));

        /// <summary>Same rule id, reported for credentials that only reach a local development database.</summary>
        public static readonly DiagnosticDescriptor HardcodedSecretLocal = new DiagnosticDescriptor(
            "SEC005", "Hardcoded secret or connection string",
            "'{0}' looks like a hardcoded secret; load it from configuration or a secret store",
            Category, DiagnosticSeverity.Info, true,
            "Secrets committed to source control are exposed to anyone with repository access.", Help("SEC005"));
    }
}
