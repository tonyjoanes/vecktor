using System;
using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace Vektor.Analyzers
{
    [DiagnosticAnalyzer(Microsoft.CodeAnalysis.LanguageNames.CSharp)]
    public sealed class WeakRandomAnalyzer : DiagnosticAnalyzer
    {
        private static readonly string[] Tokens =
            { "token", "password", "secret", "salt", "nonce", "apikey", "otp", "crypto", "session", "auth", "credential", "key" };

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } =
            ImmutableArray.Create(Descriptors.WeakRandom);

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(start =>
            {
                if (!TestProjects.IsTestAssembly(start.Compilation)) start.RegisterOperationAction(Analyze, OperationKind.ObjectCreation);
            });
        }

        private static void Analyze(OperationAnalysisContext context)
        {
            var creation = (IObjectCreationOperation)context.Operation;
            if (creation.Type?.ToDisplayString() != "System.Random") return;

            var member = context.ContainingSymbol;
            if (IsSensitive(member.Name) || IsSensitive(member.ContainingType?.Name) || IsSensitiveTarget(creation))
                context.ReportDiagnostic(Diagnostic.Create(Descriptors.WeakRandom, creation.Syntax.GetLocation()));
        }

        private static bool IsSensitiveTarget(IObjectCreationOperation creation)
        {
            switch (creation.Parent)
            {
                case IVariableInitializerOperation init when init.Parent is IVariableDeclaratorOperation d:
                    return IsSensitive(d.Symbol.Name);
                case ISimpleAssignmentOperation a when a.Target is IFieldReferenceOperation f:
                    return IsSensitive(f.Field.Name);
                case IFieldInitializerOperation fi:
                    foreach (var f in fi.InitializedFields) if (IsSensitive(f.Name)) return true;
                    return false;
                default:
                    return false;
            }
        }

        private static bool IsSensitive(string? name)
        {
            if (name == null) return false;
            foreach (var t in Tokens)
                if (name.IndexOf(t, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }
    }
}
