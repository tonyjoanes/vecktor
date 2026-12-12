using System.Collections.Immutable;
using System.Linq;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace Vektor.Analyzers
{
    [DiagnosticAnalyzer(Microsoft.CodeAnalysis.LanguageNames.CSharp)]
    public sealed class MissingAuthorizationAnalyzer : DiagnosticAnalyzer
    {
        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } =
            ImmutableArray.Create(Descriptors.MissingAuthorization);

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(start =>
            {
                if (!TestProjects.IsTestAssembly(start.Compilation)) start.RegisterSymbolAction(Analyze, SymbolKind.Method);
            });
        }

        private static void Analyze(SymbolAnalysisContext context)
        {
            var method = (IMethodSymbol)context.Symbol;
            if (method.MethodKind != MethodKind.Ordinary || method.IsStatic ||
                method.DeclaredAccessibility != Accessibility.Public) return;

            var type = method.ContainingType;
            if (!IsController(type) || HasAttribute(type, true) || HasAttribute(method, true)) return;
            if (HasAttribute(method.OverriddenMethod, true)) return;
            if (method.GetAttributes().Any(a => a.AttributeClass?.Name == "NonActionAttribute")) return;
            if (!method.GetAttributes().Any(a => IsHttpAttribute(a.AttributeClass))) return;

            context.ReportDiagnostic(Diagnostic.Create(Descriptors.MissingAuthorization, method.Locations[0], method.Name));
        }

        private static bool IsController(INamedTypeSymbol? type)
        {
            for (var t = type; t != null; t = t.BaseType)
                if (t.Name == "ControllerBase" && t.ContainingNamespace.ToDisplayString() == "Microsoft.AspNetCore.Mvc")
                    return true;
            return false;
        }

        private static bool IsHttpAttribute(INamedTypeSymbol? a)
        {
            for (var t = a; t != null; t = t.BaseType)
                if (t.Name == "HttpMethodAttribute") return true;
            return false;
        }

        private static bool HasAttribute(ISymbol? symbol, bool inherit)
        {
            if (symbol == null) return false;
            bool Match(ISymbol s) => AuthAttributes.Has(s);
            if (Match(symbol)) return true;
            if (symbol is INamedTypeSymbol nt && inherit)
                for (var b = nt.BaseType; b != null; b = b.BaseType)
                    if (Match(b)) return true;
            return false;
        }
    }
}
