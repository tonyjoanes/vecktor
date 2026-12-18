using System;
using System.Collections.Immutable;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace Vektor.Analyzers
{
    [DiagnosticAnalyzer(Microsoft.CodeAnalysis.LanguageNames.CSharp)]
    public sealed class HardcodedSecretAnalyzer : DiagnosticAnalyzer
    {
        private static readonly string[] Names =
            { "password", "passwd", "pwd", "secret", "apikey", "api_key", "accesskey", "token", "connectionstring", "privatekey" };

        private static readonly Regex ConnString = new Regex(
            @"(password|pwd)\s*=\s*[^;\s][^;]*;?", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex PasswordValue = new Regex(
            @"(?:password|pwd)\s*=\s*([^;\s]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex LocalHost = new Regex(
            @"(?:server|host|data source|address)\s*=\s*(?:tcp:)?(?:localhost|127\.0\.0\.1|\(local\)|\.)\s*(?:[,:;\\]|$)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        // Feature-flag names ("pm-31088-master-password-service") and type names ("SsoEmail2faSessionToken") often sit in
        // constants whose names contain Password/Token/Key. Real secrets are not made of whole words.
        private static readonly Regex KebabWords = new Regex(@"^(?:[a-z]+\d*|\d+)(?:-(?:[a-z]+\d*|\d+)){2,}$", RegexOptions.Compiled);
        private static readonly Regex PascalWords = new Regex(@"^(?:[A-Z][a-z]{2,}\d*[a-z]*){3,}$", RegexOptions.Compiled);
        private static readonly string[] Placeholders =
            { "pass", "password", "pwd", "secret", "changeme", "yourpassword", "your_password", "<password>", "xxx", "xxxx" };
        private static readonly Regex Bearer = new Regex(@"^Bearer\s+[A-Za-z0-9\-_\.=]{16,}$", RegexOptions.Compiled);

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } =
            ImmutableArray.Create(Descriptors.HardcodedSecret);

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(start =>
            {
                if (!TestProjects.IsTestAssembly(start.Compilation)) start.RegisterOperationAction(Analyze, OperationKind.Literal);
            });
        }

        private static void Analyze(OperationAnalysisContext context)
        {
            var literal = (ILiteralOperation)context.Operation;
            if (!(literal.ConstantValue.Value is string s) || s.Length < 4) return;

            string? name = TargetName(literal);
            bool nameHit = name != null && IsSecretName(name) && LooksLikeSecretValue(s);
            bool valueHit = ConnString.IsMatch(s) && s.IndexOf('=') > 0 && !s.Contains("{") && !AllPlaceholders(s) || Bearer.IsMatch(s);
            if (!nameHit && !valueHit) return;

            // Credentials for a database on this machine (design-time factories, local dev setups) are still
            // committed secrets, but far less exposed than ones for a real server.
            var descriptor = LocalHost.IsMatch(s) ? Descriptors.HardcodedSecretLocal : Descriptors.HardcodedSecret;
            context.ReportDiagnostic(Diagnostic.Create(descriptor, literal.Syntax.GetLocation(), name ?? "string literal"));
        }

        // "Password=pass" in a setup-screen hint, or "Password = [redacted]" in a log message, is not a secret.
        private static bool AllPlaceholders(string s)
        {
            var matches = PasswordValue.Matches(s);
            if (matches.Count == 0) return false;
            foreach (Match m in matches)
            {
                var v = m.Groups[1].Value.Trim('"', '\'', '}', '{');
                bool placeholder = Array.Exists(Placeholders, p => p.Equals(v, StringComparison.OrdinalIgnoreCase))
                    || v.Length > 1 && v[0] == '[' && v[v.Length - 1] == ']'
                    || v.Trim('*').Length == 0;
                if (!placeholder) return false;
            }
            return true;
        }

        private static bool LooksLikeSecretValue(string s) =>
            s.Length >= 6 && HasDigitOrSymbol(s) && !s.Contains(" ") && !s.Contains(":") && !s.Contains("/") && !s.Contains("__") && !s.StartsWith("<") && !s.StartsWith("{") &&
            !s.Equals("changeme", StringComparison.OrdinalIgnoreCase) &&
            !KebabWords.IsMatch(s) && !PascalWords.IsMatch(s);

        // Route names, message-template names and the like are all letters/dots; real secrets nearly always aren't.
        private static bool HasDigitOrSymbol(string s)
        {
            foreach (var ch in s)
                if (char.IsDigit(ch) || "!@#$%^&*()+=~".IndexOf(ch) >= 0) return true;
            return false;
        }

        private static bool IsSecretName(string n)
        {
            foreach (var t in Names)
                if (n.IndexOf(t, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        private static string? TargetName(IOperation op)
        {
            for (var p = op.Parent; p != null; p = p.Parent)
            {
                switch (p)
                {
                    case IVariableDeclaratorOperation d: return d.Symbol.Name;
                    case IFieldInitializerOperation fi:
                        foreach (var f in fi.InitializedFields) return f.Name;
                        return null;
                    case IPropertyInitializerOperation pi:
                        foreach (var pr in pi.InitializedProperties) return pr.Name;
                        return null;
                    case ISimpleAssignmentOperation a:
                        if (a.Target is IPropertyReferenceOperation pr2) return pr2.Property.Name;
                        if (a.Target is IFieldReferenceOperation fr) return fr.Field.Name;
                        if (a.Target is ILocalReferenceOperation lr) return lr.Local.Name;
                        return null;
                    case IBlockOperation _:
                    case IInvocationOperation _:
                        return null;
                }
            }
            return null;
        }
    }
}
