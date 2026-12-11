using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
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
            context.RegisterOperationAction(Analyze, OperationKind.SimpleAssignment);
        }

        private static void Analyze(OperationAnalysisContext context)
        {
            var assignment = (ISimpleAssignmentOperation)context.Operation;
            if (!(assignment.Target is IPropertyReferenceOperation prop) ||
                prop.Property.Name != "TypeNameHandling" ||
                prop.Property.ContainingType?.ContainingNamespace.ToDisplayString() != "Newtonsoft.Json") return;

            var value = assignment.Value.ConstantValue;
            // Constant None (0) is safe. Anything else (including non-constant) is flagged.
            if (value.HasValue && value.Value is int i && i == 0) return;

            context.ReportDiagnostic(Diagnostic.Create(Descriptors.InsecureTypeNameHandling, assignment.Syntax.GetLocation()));
        }
    }
}
