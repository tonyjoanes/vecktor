using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace Vektor.Analyzers
{
    [DiagnosticAnalyzer(Microsoft.CodeAnalysis.LanguageNames.CSharp)]
    public sealed class SqlInjectionAnalyzer : DiagnosticAnalyzer
    {
        public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics { get; } =
            ImmutableArray.Create(Descriptors.SqlInjection);

        public override void Initialize(AnalysisContext context)
        {
            context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
            context.EnableConcurrentExecution();
            context.RegisterOperationAction(AnalyzeInvocation, OperationKind.Invocation);
            context.RegisterOperationAction(AnalyzeCreation, OperationKind.ObjectCreation);
            context.RegisterOperationAction(AnalyzeAssignment, OperationKind.SimpleAssignment);
        }

        private static void AnalyzeInvocation(OperationAnalysisContext context)
        {
            var inv = (IInvocationOperation)context.Operation;
            var name = inv.TargetMethod.Name;
            if (name != "FromSqlRaw" && name != "ExecuteSqlRaw" && name != "ExecuteSqlRawAsync" && name != "SqlQueryRaw") return;
            foreach (var arg in inv.Arguments)
            {
                if (arg.Parameter?.Name == "sql" && IsDynamic(arg.Value))
                {
                    context.ReportDiagnostic(Diagnostic.Create(Descriptors.SqlInjection, arg.Syntax.GetLocation(), name));
                    return;
                }
            }
        }

        private static void AnalyzeCreation(OperationAnalysisContext context)
        {
            var creation = (IObjectCreationOperation)context.Operation;
            if (creation.Type?.Name != "SqlCommand" && creation.Type?.Name != "SqlDataAdapter") return;
            foreach (var arg in creation.Arguments)
            {
                if (arg.Parameter?.Type.SpecialType == SpecialType.System_String && IsDynamic(arg.Value))
                {
                    context.ReportDiagnostic(Diagnostic.Create(Descriptors.SqlInjection, arg.Syntax.GetLocation(), creation.Type.Name));
                    return;
                }
            }
        }

        private static void AnalyzeAssignment(OperationAnalysisContext context)
        {
            var a = (ISimpleAssignmentOperation)context.Operation;
            if (a.Target is IPropertyReferenceOperation p && p.Property.Name == "CommandText" && IsDynamic(a.Value))
                context.ReportDiagnostic(Diagnostic.Create(Descriptors.SqlInjection, a.Value.Syntax.GetLocation(), "CommandText"));
        }

        private static bool IsDynamic(IOperation op)
        {
            op = Unwrap(op);
            if (op.ConstantValue.HasValue) return false;
            if (op is IInterpolatedStringOperation interp)
            {
                foreach (var part in interp.Parts)
                    if (part is IInterpolationOperation i && !Unwrap(i.Expression).ConstantValue.HasValue) return true;
                return false;
            }
            return op is IBinaryOperation bin && bin.OperatorKind == BinaryOperatorKind.Add;
        }

        private static IOperation Unwrap(IOperation op)
        {
            while (op is IConversionOperation c) op = c.Operand;
            return op;
        }
    }
}
