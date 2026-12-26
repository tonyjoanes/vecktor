using System.Collections.Immutable;
using System.Linq;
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
            context.RegisterCompilationStartAction(start =>
            {
                if (TestProjects.IsTestAssembly(start.Compilation)) return;
                start.RegisterOperationAction(AnalyzeInvocation, OperationKind.Invocation);
                start.RegisterOperationAction(AnalyzeCreation, OperationKind.ObjectCreation);
                start.RegisterOperationAction(AnalyzeAssignment, OperationKind.SimpleAssignment);
            });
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

        private static bool IsDynamic(IOperation op) => IsDynamic(op, 0);

        private static bool IsDynamic(IOperation op, int depth)
        {
            op = Unwrap(op);
            if (op.ConstantValue.HasValue) return false;
            // SQL built into a local earlier in the same method: var sql = "..." + term; cmd.CommandText = sql;
            if (op is ILocalReferenceOperation local && depth < 4) return LocalHoldsDynamicSql(local, depth);
            if (op is IInterpolatedStringOperation interp)
            {
                foreach (var part in interp.Parts)
                    if (part is IInterpolationOperation i && IsUntrusted(i.Expression)) return true;
                return false;
            }
            return op is IBinaryOperation bin && bin.OperatorKind == BinaryOperatorKind.Add &&
                   (IsUntrusted(bin.LeftOperand) || IsUntrusted(bin.RightOperand) || IsDynamic(bin.LeftOperand, depth) || IsDynamic(bin.RightOperand, depth));
        }

        /// <summary>
        /// Constants and members of this instance (injected configuration such as schema/table names, which cannot be
        /// parameterized anyway) are trusted. Parameters, locals and anything computed are not.
        /// </summary>
        private static bool IsUntrusted(IOperation op) => IsUntrusted(op, 0);

        private static bool IsUntrusted(IOperation op, int depth)
        {
            op = Unwrap(op);
            if (op.ConstantValue.HasValue) return false;
            switch (op)
            {
                case IFieldReferenceOperation f: return !IsThisRooted(f.Instance) && !f.Field.IsStatic;
                case IPropertyReferenceOperation p: return !IsThisRooted(p.Instance) && !p.Property.IsStatic;
                case IInvocationOperation inv when inv.TargetMethod.Name == "nameof": return false;
                case IBinaryOperation bin when bin.OperatorKind == BinaryOperatorKind.Add: return IsDynamic(bin, depth);
                // SqlCommandBuilder.QuoteIdentifier and friends exist to make an identifier safe to splice into SQL.
                case IInvocationOperation inv when IsIdentifierQuoter(inv.TargetMethod.Name): return false;
                case ILocalReferenceOperation l when IsAssignedFromQuoter(l.Local): return false;
                default: return true;
            }
        }


        /// <summary>
        /// A local holds dynamic SQL when its declaration initializer, or an assignment to it anywhere in the same
        /// method, is a dynamic interpolated/concatenated string. Parameters are not locals, so SQL passed in by a
        /// caller is still not inspected.
        /// </summary>
        private static bool LocalHoldsDynamicSql(ILocalReferenceOperation local, int depth)
        {
            foreach (var reference in local.Local.DeclaringSyntaxReferences)
            {
                if (reference.GetSyntax() is Microsoft.CodeAnalysis.CSharp.Syntax.VariableDeclaratorSyntax d && d.Initializer != null)
                {
                    var model = local.SemanticModel;
                    if (model != null && model.SyntaxTree == d.SyntaxTree)
                    {
                        var init = model.GetOperation(d.Initializer.Value);
                        if (init != null && IsDynamic(init, depth + 1)) return true;
                    }
                }
            }

            IOperation root = local;
            while (root.Parent != null) root = root.Parent;
            foreach (var node in root.DescendantsAndSelf())
            {
                if (node is ISimpleAssignmentOperation a && a.Target is ILocalReferenceOperation t &&
                    SymbolEqualityComparer.Default.Equals(t.Local, local.Local) && IsDynamic(a.Value, depth + 1))
                    return true;
                if (node is ICompoundAssignmentOperation c && c.Target is ILocalReferenceOperation ct &&
                    SymbolEqualityComparer.Default.Equals(ct.Local, local.Local) &&
                    (IsUntrusted(c.Value, depth + 1) || IsDynamic(c.Value, depth + 1)))
                    return true;
            }
            return false;
        }

        /// <summary>
        /// Methods that exist to make a value safe to splice into SQL: QuoteIdentifier, DelimitIdentifier, anything
        /// starting with Quote or Delimit, and Format/Escape helpers whose name says they handle SQL, literals or
        /// identifiers (FormatLiteral, EscapeSqlString). A bare Escape or Format is not trusted: Regex.Escape and
        /// string formatting do not protect a query. This goes by name, so a method that is named like a quoter but
        /// does not quote would hide a real finding.
        /// </summary>
        private static bool IsIdentifierQuoter(string name) =>
            name.StartsWith("Quote", System.StringComparison.Ordinal) || name.StartsWith("Delimit", System.StringComparison.Ordinal) ||
            (name.StartsWith("Format", System.StringComparison.Ordinal) || name.StartsWith("Escape", System.StringComparison.Ordinal)) &&
            (name.IndexOf("Literal", System.StringComparison.Ordinal) >= 0 || name.IndexOf("Identifier", System.StringComparison.Ordinal) >= 0 ||
             name.IndexOf("Sql", System.StringComparison.OrdinalIgnoreCase) >= 0);

        // A local counts as quoted when its declaration initializes it from a quoting call, e.g.
        //   var q = new SqlCommandBuilder().QuoteIdentifier(name);
        // or from a string.Join whose items are all quoting calls, e.g.
        //   var cols = string.Join(", ", props.Select(p => helper.DelimitIdentifier(p.Name)));
        private static bool IsAssignedFromQuoter(ILocalSymbol local)
        {
            foreach (var reference in local.DeclaringSyntaxReferences)
            {
                if (reference.GetSyntax() is Microsoft.CodeAnalysis.CSharp.Syntax.VariableDeclaratorSyntax d &&
                    d.Initializer?.Value is Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax call &&
                    (IsQuoterCall(call) || IsQuotingJoin(call)))
                    return true;
            }
            return false;
        }

        private static bool IsQuoterCall(Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax call) =>
            call.Expression is Microsoft.CodeAnalysis.CSharp.Syntax.MemberAccessExpressionSyntax m
                ? IsIdentifierQuoter(m.Name.Identifier.ValueText)
                : call.Expression is Microsoft.CodeAnalysis.CSharp.Syntax.IdentifierNameSyntax id && IsIdentifierQuoter(id.Identifier.ValueText);

        // string.Join(separator, items): safe when every item is a quoting call, or the items come from a Select
        // whose projection is a quoting call (optionally followed by ToArray/ToList). Anything else is not trusted.
        private static bool IsQuotingJoin(Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax call)
        {
            if (call.Expression is not Microsoft.CodeAnalysis.CSharp.Syntax.MemberAccessExpressionSyntax { Name.Identifier.ValueText: "Join" } join ||
                join.Expression.ToString() is not ("string" or "String" or "System.String")) return false;
            var items = call.ArgumentList.Arguments.Skip(1).Select(a => a.Expression).ToList();
            return items.Count > 0 && items.All(IsQuotedItems);
        }

        private static bool IsQuotedItems(Microsoft.CodeAnalysis.CSharp.Syntax.ExpressionSyntax e)
        {
            while (e is Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax
                   {
                       Expression: Microsoft.CodeAnalysis.CSharp.Syntax.MemberAccessExpressionSyntax { Name.Identifier.ValueText: "ToArray" or "ToList" } toList,
                       ArgumentList.Arguments.Count: 0,
                   })
                e = toList.Expression;

            if (e is not Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax inv) return false;
            if (IsQuoterCall(inv)) return true;
            if (inv.Expression is Microsoft.CodeAnalysis.CSharp.Syntax.MemberAccessExpressionSyntax { Name.Identifier.ValueText: "Select" } &&
                inv.ArgumentList.Arguments.LastOrDefault()?.Expression is Microsoft.CodeAnalysis.CSharp.Syntax.LambdaExpressionSyntax lambda)
            {
                var body = lambda.ExpressionBody as Microsoft.CodeAnalysis.CSharp.Syntax.ExpressionSyntax;
                while (body is Microsoft.CodeAnalysis.CSharp.Syntax.ParenthesizedExpressionSyntax p) body = p.Expression;
                // The null-forgiving `!` after a quoting call is still a quoting call.
                while (body is Microsoft.CodeAnalysis.CSharp.Syntax.PostfixUnaryExpressionSyntax post) body = post.Operand;
                return body is Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax q && IsQuoterCall(q);
            }
            return false;
        }

        private static bool IsThisRooted(IOperation? op)
        {
            while (op != null)
            {
                switch (Unwrap(op))
                {
                    case IInstanceReferenceOperation _: return true;
                    case IFieldReferenceOperation f: op = f.Instance; break;
                    case IPropertyReferenceOperation p: op = p.Instance; break;
                    default: return false;
                }
            }
            return false;
        }

        private static IOperation Unwrap(IOperation op)
        {
            while (op is IConversionOperation c) op = c.Operand;
            return op;
        }
    }
}
