using System.Collections.Immutable;
using System.Linq;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace Vektor.Analyzers
{
    /// <summary>SEC001 for minimal APIs: MapGet/MapPost/... with no explicit authorization intent.</summary>
    [DiagnosticAnalyzer(Microsoft.CodeAnalysis.LanguageNames.CSharp)]
    public sealed class MinimalApiAuthorizationAnalyzer : DiagnosticAnalyzer
    {
        private static readonly ImmutableHashSet<string> MapMethods = ImmutableHashSet.Create(
            "MapGet", "MapPost", "MapPut", "MapDelete", "MapPatch", "Map", "MapMethods");

        private static readonly ImmutableHashSet<string> AuthMethods = ImmutableHashSet.Create(
            "RequireAuthorization", "AllowAnonymous");

        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } =
            ImmutableArray.Create(Descriptors.MissingAuthorization);

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(start =>
            {
                if (!TestProjects.IsTestAssembly(start.Compilation)) start.RegisterOperationAction(Analyze, OperationKind.Invocation);
            });
        }

        private static void Analyze(OperationAnalysisContext context)
        {
            var inv = (IInvocationOperation)context.Operation;
            var method = inv.TargetMethod;
            if (!MapMethods.Contains(method.Name) ||
                method.ContainingType?.Name != "EndpointRouteBuilderExtensions" ||
                method.ContainingNamespace?.ToDisplayString() != "Microsoft.AspNetCore.Builder") return;

            if (ReturnsEndpointBuilder(context.ContainingSymbol) || ChainedAfter(inv) || HandlerHasAttribute(inv) || ReceiverIsSecured(inv, context.Compilation, 0)) return;

            var location = (inv.Syntax as Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax)?.Expression is
                Microsoft.CodeAnalysis.CSharp.Syntax.MemberAccessExpressionSyntax ma
                ? ma.Name.GetLocation()
                : inv.Syntax.GetLocation();
            context.ReportDiagnostic(Diagnostic.Create(Descriptors.MissingAuthorization, location, method.Name));
        }

        /// <summary>
        /// Helpers such as MapOrdersApi(this IEndpointRouteBuilder app) that return the builder or group leave
        /// authorization to the caller (app.MapOrdersApi().RequireAuthorization()), which we cannot see from here.
        /// </summary>
        private static bool ReturnsEndpointBuilder(ISymbol? containing)
        {
            if (!(containing is IMethodSymbol m) || !(m.ReturnType is INamedTypeSymbol rt)) return false;
            bool Is(INamedTypeSymbol t) => t.Name == "IEndpointRouteBuilder" || t.Name == "IEndpointConventionBuilder";
            return Is(rt) || rt.AllInterfaces.Any(Is);
        }

        /// <summary>app.MapGet(...).RequireAuthorization() — the call is the receiver of an auth call further up.</summary>
        private static bool ChainedAfter(IOperation op)
        {
            var current = op;
            while (true)
            {
                var parent = current.Parent;
                while (parent is IConversionOperation || parent is IArgumentOperation) parent = parent.Parent;
                if (!(parent is IInvocationOperation outer)) return false;
                if (AuthMethods.Contains(outer.TargetMethod.Name)) return true;
                current = outer;
            }
        }

        private static bool HandlerHasAttribute(IInvocationOperation inv)
        {
            foreach (var arg in inv.Arguments)
            {
                var value = arg.Value;
                while (value is IConversionOperation || value is IDelegateCreationOperation)
                    value = value is IConversionOperation c ? c.Operand : ((IDelegateCreationOperation)value).Target;
                ISymbol? handler = null;
                if (value is IAnonymousFunctionOperation lambda) handler = lambda.Symbol;
                else if (value is IMethodReferenceOperation mr) handler = mr.Method;
                if (handler != null && AuthAttributes.Has(handler))
                    return true;
            }
            return false;
        }

        /// <summary>The builder the endpoint is mapped on (e.g. a MapGroup(...).RequireAuthorization() group).</summary>
        private static bool ReceiverIsSecured(IInvocationOperation inv, Compilation compilation, int depth)
        {
            if (depth > 6 || inv.Arguments.Length == 0) return false;
            return IsSecured(inv.Arguments[0].Value, compilation, depth + 1);
        }

        private static bool IsSecured(IOperation op, Compilation compilation, int depth)
        {
            if (depth > 6) return false;
            while (op is IConversionOperation c) op = c.Operand;

            switch (op)
            {
                case IInvocationOperation i:
                    if (AuthMethods.Contains(i.TargetMethod.Name)) return true;
                    // MapGroup(...) / other fluent calls: look at their receiver.
                    return i.Arguments.Length > 0 && IsSecured(i.Arguments[0].Value, compilation, depth + 1);

                case ILocalReferenceOperation local:
                    foreach (var reference in local.Local.DeclaringSyntaxReferences)
                    {
                        var node = reference.GetSyntax();
                        var model = compilation.GetSemanticModel(node.SyntaxTree);
                        var declaration = node as Microsoft.CodeAnalysis.CSharp.Syntax.VariableDeclaratorSyntax;
                        var init = declaration?.Initializer?.Value;
                        var initOp = init == null ? null : model.GetOperation(init);
                        if (initOp != null && IsSecured(initOp, compilation, depth + 1)) return true;
                    }
                    return false;

                default:
                    return false;
            }
        }
    }
}
