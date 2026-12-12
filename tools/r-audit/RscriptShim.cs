using System;
using System.Diagnostics;
using System.Linq;
using System.Text;

internal static class RscriptShim
{
    private static int Main(string[] args)
    {
        var node = Environment.GetEnvironmentVariable("R_AUDIT_NODE");
        var runner = Environment.GetEnvironmentVariable("R_AUDIT_RUNNER");
        if (String.IsNullOrEmpty(node) || String.IsNullOrEmpty(runner))
        {
            Console.Error.WriteLine("[r-audit] Start an audited shell before using this Rscript shim.");
            return 1;
        }

        var arguments = new[] { runner, "intercept" }.Concat(args).Select(Quote);
        var launch = new ProcessStartInfo(node, String.Join(" ", arguments))
        {
            UseShellExecute = false,
        };
        Console.CancelKeyPress += (sender, signal) => signal.Cancel = true;
        try
        {
            using (var child = Process.Start(launch))
            {
                child.WaitForExit();
                return child.ExitCode;
            }
        }
        catch (Exception error)
        {
            Console.Error.WriteLine("[r-audit] " + error.Message);
            return 1;
        }
    }

    // Apply the Windows argv rules without routing arguments through cmd.exe.
    private static string Quote(string argument)
    {
        var quoted = new StringBuilder("\"");
        var slashes = 0;
        foreach (var character in argument)
        {
            if (character == '\\')
            {
                slashes++;
                continue;
            }
            quoted.Append('\\', character == '"' ? 2 * slashes + 1 : slashes);
            quoted.Append(character);
            slashes = 0;
        }
        return quoted.Append('\\', 2 * slashes).Append('"').ToString();
    }
}
