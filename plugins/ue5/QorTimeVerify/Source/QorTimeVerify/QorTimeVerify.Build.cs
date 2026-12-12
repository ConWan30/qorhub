using System.IO;
using UnrealBuildTool;

public class QorTimeVerify : ModuleRules
{
    public QorTimeVerify(ReadOnlyTargetRules Target) : base(Target)
    {
        PCHUsage = PCHUsageMode.UseExplicitOrSharedPCHs;
        PublicDependencyModuleNames.AddRange(new[] { "Core", "CoreUObject", "Engine" });
        string Library;
        if (Target.Platform == UnrealTargetPlatform.Win64)
            Library = "qor_core.lib";
        else if (Target.Platform == UnrealTargetPlatform.Linux)
            Library = "libqor_core.a";
        else
            throw new BuildException("QorTimeVerify supports Win64 and Linux only.");

        string Root = Path.Combine(PluginDirectory, "ThirdParty", "QorCore");
        PublicSystemIncludePaths.Add(Path.Combine(Root, "Include"));
        PublicDefinitions.Add("QORTIME_USE_EXTERNAL_ABI=1");
        PublicAdditionalLibraries.Add(Path.Combine(Root, "Lib", Target.Platform.ToString(), Library));

        if (Target.Platform == UnrealTargetPlatform.Win64)
        {
            PublicSystemLibraries.AddRange(new[] { "ws2_32.lib", "bcrypt.lib", "userenv.lib", "ntdll.lib" });
        }
        else if (Target.Platform == UnrealTargetPlatform.Linux)
        {
            PublicSystemLibraries.AddRange(new[] { "pthread", "dl", "m" });
        }
    }
}
