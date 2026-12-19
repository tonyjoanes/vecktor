using System.Collections.Immutable;
using System.Linq;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace Vektor.Analyzers
{
    [DiagnosticAnalyzer(Microsoft.CodeAnalysis.LanguageNames.CSharp)]
    public sealed class InsecureTypeNameHandlingAnalyzer : DiagnosticAnalyzer
    {
        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } =
            ImmutableArray.Create(Descriptors.InsecureTypeNameHandling);

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterCompilationStartAction(start =>
            {
                // Test assemblies exercise serializers with type names on purpose, as SEC003-SEC005 already assume.
                if (TestProjects.IsTestAssembly(start.Compilation)) return;
                start.RegisterOperationAction(ctx => Analyze(ctx, start.Compilation), OperationKind.SimpleAssignment);
            });
        }

        private static void Analyze(OperationAnalysisContext context, Compilation compilation)
        {
            var assignment = (ISimpleAssignmentOperation)context.Operation;
            if (!(assignment.Target is IPropertyReferenceOperation prop) ||
                prop.Property.Name != "TypeNameHandling" ||
                prop.Property.ContainingType?.ContainingNamespace.ToDisplayString() != "Newtonsoft.Json") return;

            var value = assignment.Value.ConstantValue;
            // Constant None (0) is safe. Anything else (including non-constant) is flagged.
            if (value.HasValue && value.Value is int i && i == 0) return;

            // Copying TypeNameHandling from settings that are only ever None (MassTransit copies its default
            // settings into an XML serializer) does not turn type names on.
            if (IsCopyOfNoneOnlySettings(assignment.Value, compilation, 0)) return;

            context.ReportDiagnostic(Diagnostic.Create(Descriptors.InsecureTypeNameHandling, assignment.Syntax.GetLocation()));
        }

        /// <summary>True for <c>x.TypeNameHandling</c> (or a local holding it) where x is a settings object created in
        /// this compilation with TypeNameHandling absent (None by default) or None, and never changed afterwards.</summary>
        private static bool IsCopyOfNoneOnlySettings(IOperation value, Compilation compilation, int depth)
        {
            if (depth > 4) return false;
            while (value is IConversionOperation c) value = c.Operand;

            if (value is ILocalReferenceOperation local)
            {
                var init = SingleInitializer(local.Local, compilation);
                return init != null && !IsReassigned(local.Local, compilation) && IsCopyOfNoneOnlySettings(init, compilation, depth + 1);
            }

            if (!(value is IPropertyReferenceOperation copied) || !IsTypeNameHandling(copied.Property)) return false;

            var source = copied.Instance;
            while (source is IConversionOperation sc) source = sc.Operand;
            IOperation? creationOverride = null;
            ISymbol? settings = source switch
            {
                IPropertyReferenceOperation p => p.Property,
                IFieldReferenceOperation f => f.Field,
                ILocalReferenceOperation l => l.Local,
                _ => null,
            };
            // var source = SomeType.Settings; ... source.TypeNameHandling: follow the local to what it holds.
            for (int hop = 0; settings is ILocalSymbol held && hop < 4; hop++)
            {
                if (IsReassigned(held, compilation)) return false;
                var heldInit = SingleInitializer(held, compilation);
                while (heldInit is IConversionOperation hc) heldInit = hc.Operand;
                settings = heldInit switch
                {
                    IPropertyReferenceOperation p => p.Property,
                    IFieldReferenceOperation f => f.Field,
                    ILocalReferenceOperation l => l.Local,
                    _ => null,
                };
                if (heldInit is IObjectCreationOperation) { creationOverride = heldInit; break; }
            }
            if (settings == null && creationOverride == null) return false;
            // Code outside this compilation can write to a public or protected settings member, so "never changed" can
            // only be judged for private and internal ones (internal ignores InternalsVisibleTo).
            if ((settings is IFieldSymbol || settings is IPropertySymbol) &&
                settings.DeclaredAccessibility != Accessibility.Private && settings.DeclaredAccessibility != Accessibility.Internal) return false;

            // The settings must be created right where they are declared.
            var creation = creationOverride ?? SingleInitializer(settings!, compilation);
            while (creation is IConversionOperation cc) creation = cc.Operand;
            if (!(creation is IObjectCreationOperation obj) || !IsSettingsType(obj.Type) || obj.Arguments.Length > 0) return false;
            if (obj.Initializer != null)
            {
                foreach (var init in obj.Initializer.Initializers)
                {
                    if (!(init is ISimpleAssignmentOperation a)) return false;
                    if (a.Target is IPropertyReferenceOperation p && p.Property.Name == "TypeNameHandling")
                    {
                        var v = a.Value.ConstantValue;
                        if (!(v.HasValue && v.Value is int i && i == 0)) return false;
                    }
                }
            }

            return settings == null || !IsReassigned(settings, compilation);
        }

        private static bool IsTypeNameHandling(IPropertySymbol property) =>
            property.Name == "TypeNameHandling" && property.ContainingType?.ContainingNamespace.ToDisplayString() == "Newtonsoft.Json";

        private static bool IsSettingsType(ITypeSymbol? type) =>
            type != null && (type.Name == "JsonSerializerSettings" || type.Name == "JsonSerializer") &&
            type.ContainingNamespace?.ToDisplayString() == "Newtonsoft.Json";

        /// <summary>The initializer expression of a field, property or local declared exactly once in source.</summary>
        private static IOperation? SingleInitializer(ISymbol symbol, Compilation compilation)
        {
            if (symbol.DeclaringSyntaxReferences.Length != 1) return null;
            var declaration = symbol.DeclaringSyntaxReferences[0].GetSyntax();
            ExpressionSyntax? initializer = declaration switch
            {
                VariableDeclaratorSyntax v => v.Initializer?.Value,
                PropertyDeclarationSyntax p => p.Initializer?.Value,
                _ => null,
            };
            if (initializer == null && (symbol is IFieldSymbol || symbol is IPropertySymbol))
                initializer = SingleStaticConstructorAssignment(symbol);
            if (initializer == null) return null;
            return compilation.GetSemanticModel(initializer.SyntaxTree).GetOperation(initializer);
        }

        /// <summary>MassTransit assigns its settings fields in the static constructor rather than at declaration.
        /// Returns the right-hand side when that is the only assignment to the symbol in its type.</summary>
        private static ExpressionSyntax? SingleStaticConstructorAssignment(ISymbol symbol)
        {
            var declaration = symbol.DeclaringSyntaxReferences[0].GetSyntax();
            var type = declaration.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault();
            if (type == null) return null;
            ExpressionSyntax? found = null;
            foreach (var assignment in type.DescendantNodes().OfType<AssignmentExpressionSyntax>())
            {
                var left = assignment.Left;
                var name = left is IdentifierNameSyntax id ? id.Identifier.ValueText
                    : left is MemberAccessExpressionSyntax ma && ma.Expression is IdentifierNameSyntax or ThisExpressionSyntax ? ma.Name.Identifier.ValueText
                    : null;
                if (name != symbol.Name) continue;
                if (!assignment.Ancestors().OfType<ConstructorDeclarationSyntax>().Any(c => c.Modifiers.Any(SyntaxKind.StaticKeyword))) return null;
                if (found != null || !assignment.IsKind(SyntaxKind.SimpleAssignmentExpression)) return null;
                found = assignment.Right;
            }
            return found;
        }

        /// <summary>
        /// True if the settings object (or its TypeNameHandling) may be written after creation: assigned again, passed by
        /// ref/out, or a <c>settings.TypeNameHandling = ...</c> anywhere in the compilation. Also true for locals and
        /// fields passed as arguments, since the callee could change them.
        /// </summary>
        private static bool IsReassigned(ISymbol settings, Compilation compilation)
        {
            foreach (var tree in compilation.SyntaxTrees)
            {
                var root = tree.GetRoot();
                var candidates = root.DescendantNodes().OfType<IdentifierNameSyntax>()
                    .Where(id => id.Identifier.ValueText == settings.Name).ToList();
                if (candidates.Count == 0) continue;
                var model = compilation.GetSemanticModel(tree);
                foreach (var id in candidates)
                {
                    if (!SymbolEqualityComparer.Default.Equals(model.GetSymbolInfo(id).Symbol, settings)) continue;

                    SyntaxNode expr = id;
                    while (expr.Parent is MemberAccessExpressionSyntax ma && ma.Expression == expr) expr = ma;
                    var parent = expr.Parent;

                    // settings = ... (the defining assignment in a static constructor is the creation, not a change)
                    if (parent is AssignmentExpressionSyntax direct && direct.Left == expr && !IsOwnInitializer(expr, settings) &&
                        !(expr == id && SingleStaticConstructorAssignment(settings) == direct.Right)) return true;
                    // settings.TypeNameHandling = ... (also += etc.)
                    if (parent is AssignmentExpressionSyntax member && member.Left == expr && expr != id) return true;
                    // ref/out settings, or settings handed to a method that could mutate it
                    if (parent is ArgumentSyntax) return true;
                    if (parent is RefExpressionSyntax) return true;
                }
            }
            return false;
        }

        private static bool IsOwnInitializer(SyntaxNode expr, ISymbol settings) =>
            settings.DeclaringSyntaxReferences.Any(r => r.GetSyntax().Span.Contains(expr.Span));
    }
}
