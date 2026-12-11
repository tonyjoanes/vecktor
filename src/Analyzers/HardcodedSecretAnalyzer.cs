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
            bool valueHit = ConnString.IsMatch(s) && s.IndexOf('=') > 0 && !s.Contains("{") || Bearer.IsMatch(s);
            if (!nameHit && !valueHit) return;

            context.ReportDiagnostic(Diagnostic.Create(Descriptors.HardcodedSecret, literal.Syntax.GetLocation(), name ?? "string literal"));
        }

        private static bool LooksLikeSecretValue(string s) =>
            s.Length >= 6 && HasDigitOrSymbol(s) && !s.Contains(" ") && !s.Contains(":") && !s.Contains("/") && !s.Contains("__") && !s.StartsWith("<") && !s.StartsWith("{") &&
            !s.Equals("changeme", StringComparison.OrdinalIgnoreCase);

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
