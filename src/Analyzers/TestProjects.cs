using System.Linq;
using Microsoft.CodeAnalysis;

namespace Vektor.Analyzers
{
    internal static class TestProjects
    {
        private static readonly string[] Frameworks =
            { "xunit.core", "xunit.v3.core", "nunit.framework", "Microsoft.VisualStudio.TestPlatform.TestFramework", "MSTest.TestFramework", "TUnit.Core" };

        /// <summary>Test assemblies legitimately contain fake credentials and throwaway randomness.</summary>
        public static bool IsTestAssembly(Compilation compilation) =>
            compilation.ReferencedAssemblyNames.Any(a => Frameworks.Contains(a.Name));
    }
}
