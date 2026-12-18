using System.Collections.Immutable;
using System.Linq;
using Microsoft.CodeAnalysis.CSharp.Syntax;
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
            if (!MapMethods.Contains(method.Name)) return;
            if (!IsFrameworkMap(method) && !IsWrapperMethod(method)) return;
            // Inside an app-defined wrapper the framework call is the same endpoint; it is reported at the wrapper call.
            if (IsFrameworkMap(method) && IsWrapperMethod(context.ContainingSymbol as IMethodSymbol)) return;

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
        private static bool IsFrameworkMap(IMethodSymbol method) =>
            method.ContainingType?.Name == "EndpointRouteBuilderExtensions" &&
            method.ContainingNamespace?.ToDisplayString() == "Microsoft.AspNetCore.Builder";

        private static readonly ImmutableHashSet<string> WrapperMapMethods = MapMethods.Remove("Map");

        /// <summary>An app-defined Map* extension method on IEndpointRouteBuilder, e.g. CleanArchitecture's
        /// MapGet(this IEndpointRouteBuilder builder, Delegate handler, string pattern = "").</summary>
        private static bool IsWrapperMethod(IMethodSymbol? method)
        {
            if (method == null || !method.IsStatic || !WrapperMapMethods.Contains(method.Name)) return false;
            var definition = method.ReducedFrom ?? method;
            if (!definition.IsExtensionMethod || definition.Parameters.Length == 0) return false;
            if (IsFrameworkMap(definition)) return false;
            return IsEndpointRouteBuilder(definition.Parameters[0].Type);
        }

        private static bool IsEndpointRouteBuilder(ITypeSymbol type)
        {
            static bool Is(ITypeSymbol t) => t.Name == "IEndpointRouteBuilder";
            return Is(type) || type.AllInterfaces.Any(Is);
        }

        /// <summary>
        /// <c>groupBuilder.RequireAuthorization();</c> earlier in the same method, as a separate straight-line statement,
        /// on the same parameter or local (CleanArchitecture's endpoint groups).
        /// </summary>
        private static bool SecuredEarlierInMethod(ISymbol symbol, SyntaxNode use, Compilation compilation)
        {
            var body = use.Ancestors().OfType<BlockSyntax>().FirstOrDefault(b =>
                b.Parent is BaseMethodDeclarationSyntax || b.Parent is LocalFunctionStatementSyntax || b.Parent is AccessorDeclarationSyntax);
            if (body == null) return false;

            var model = compilation.GetSemanticModel(use.SyntaxTree);
            foreach (var statement in body.DescendantNodes().OfType<ExpressionStatementSyntax>())
            {
                if (statement.SpanStart >= use.SpanStart) continue;
                // Straight-line only: every ancestor between the statement and the method body is a block, and the
                // statement's block contains the use (so not inside an if/loop that the use is outside of).
                if (!statement.Ancestors().TakeWhile(a => a != body).All(a => a is BlockSyntax)) continue;
                if (!(statement.Parent is BlockSyntax owner) || !owner.Span.Contains(use.Span)) continue;

                ExpressionSyntax? expr = statement.Expression;
                while (expr is InvocationExpressionSyntax call)
                {
                    if (!(call.Expression is MemberAccessExpressionSyntax ma)) break;
                    if (AuthMethods.Contains(ma.Name.Identifier.ValueText) &&
                        SymbolEqualityComparer.Default.Equals(model.GetSymbolInfo(ma.Expression).Symbol, symbol))
                        return true;
                    // fluent: group.RequireAuthorization().WithTags(...) - keep looking down the receiver chain
                    expr = ma.Expression;
                }
            }
            return false;
        }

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

                case IParameterReferenceOperation parameter:
                    return SecuredEarlierInMethod(parameter.Parameter, parameter.Syntax, compilation);

                case ILocalReferenceOperation local:
                    if (SecuredEarlierInMethod(local.Local, local.Syntax, compilation)) return true;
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
