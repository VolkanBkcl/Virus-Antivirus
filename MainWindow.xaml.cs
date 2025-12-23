using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Forms;
using MessageBox = System.Windows.MessageBox;

namespace AntivirusSim;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<ScanResult> _results = new();

    // Sahte bilinen virüs veritabanı: Hash eşleşirse tehdit kabul ediyoruz.
    private readonly List<string> _knownVirusHashes =
    [
        // EICAR test dosyasının SHA-256 hash'i
        "275a021bbfb6480f4ab339d69ae0b22e8f4b5071e7c70a47c21a220c2e5e3645"
        // İsterseniz yeni hash'ler ekleyebilirsiniz
    ];

    private FileSystemWatcher? _watcher;
    private string? _targetFolder;
    private readonly string _quarantinePath = Path.Combine(AppContext.BaseDirectory, "Quarantine");

    public MainWindow()
    {
        InitializeComponent();
        ListResults.ItemsSource = _results;
        Directory.CreateDirectory(_quarantinePath);
    }

    private void BtnSelectFolder_Click(object sender, RoutedEventArgs e)
    {
        using var dialog = new FolderBrowserDialog();
        if (dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK)
        {
            _targetFolder = dialog.SelectedPath;
            TxtSelectedFolder.Text = _targetFolder;
        }
    }

    private async void BtnScan_Click(object sender, RoutedEventArgs e)
    {
        if (!EnsureTargetFolderSelected())
            return;

        await ScanFolderAsync(_targetFolder!);
    }

    private async Task ScanFolderAsync(string folder)
    {
        BtnScan.IsEnabled = false;
        _results.Clear();
        TxtStatus.Text = "Taranıyor...";

        var files = Directory.GetFiles(folder, "*.*", SearchOption.AllDirectories);
        int total = files.Length;
        int current = 0;

        foreach (var file in files)
        {
            current++;
            try
            {
                var result = await ScanFileAsync(file);
                _results.Add(result);

                if (result.IsThreat)
                    await MoveToQuarantineAsync(file);
            }
            catch (Exception ex)
            {
                _results.Add(new ScanResult { FilePath = file, Status = "Hata", Hash = ex.Message });
            }

            ProgressScan.Value = total == 0 ? 0 : current * 100.0 / total;
        }

        TxtStatus.Text = "Tamamlandı";
        BtnScan.IsEnabled = true;
    }

    private async Task<ScanResult> ScanFileAsync(string filePath)
    {
        // Hashing CPU-bound + IO olduğu için UI'ı bloklamamak adına Task.Run kullandık.
        string hash = await Task.Run(async () =>
        {
            using var stream = File.OpenRead(filePath);

            // Hash algoritması: SHA-256, antivirüslerde imza tabanlı tespitte sık kullanılır.
            using var sha = SHA256.Create();
            var bytes = await sha.ComputeHashAsync(stream);
            return Convert.ToHexString(bytes).ToLowerInvariant();
        });

        bool isThreat = _knownVirusHashes.Contains(hash);

        return new ScanResult
        {
            FilePath = filePath,
            Hash = hash,
            Status = isThreat ? "Tehdit" : "Temiz",
            IsThreat = isThreat
        };
    }

    private async Task MoveToQuarantineAsync(string originalPath)
    {
        // Karantina: dosyayı silmek yerine uygulamanın kökünde Quarantine altına taşıyoruz.
        string fileName = Path.GetFileName(originalPath);
        string quarantinedName = $"{Guid.NewGuid()}_{fileName}.vir";
        string targetPath = Path.Combine(_quarantinePath, quarantinedName);

        await Task.Run(() => File.Move(originalPath, targetPath, overwrite: false));
    }

    private async void BtnCreateEicar_Click(object sender, RoutedEventArgs e)
    {
        if (!EnsureTargetFolderSelected())
            return;

        string eicarContent = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        string targetFile = Path.Combine(_targetFolder!, "eicar.txt");
        await File.WriteAllTextAsync(targetFile, eicarContent, Encoding.ASCII);
        MessageBox.Show("EICAR test dosyası oluşturuldu. Taramayı başlatın veya gerçek zamanlı izleme açıksa otomatik yakalanacak.");
    }

    private void ChkRealtime_Checked(object sender, RoutedEventArgs e) => ToggleWatcher(true);

    private void ChkRealtime_Unchecked(object sender, RoutedEventArgs e) => ToggleWatcher(false);

    private void ToggleWatcher(bool enable)
    {
        if (!enable)
        {
            _watcher?.Dispose();
            _watcher = null;
            return;
        }

        if (!EnsureTargetFolderSelected())
        {
            ChkRealtime.IsChecked = false;
            return;
        }

        _watcher?.Dispose();

        // FileSystemWatcher: klasöre yeni dosya geldiğinde veya değiştiğinde tetiklenir.
        _watcher = new FileSystemWatcher(_targetFolder!)
        {
            IncludeSubdirectories = true,
            EnableRaisingEvents = true
        };

        _watcher.Created += async (_, args) => await Dispatcher.InvokeAsync(async () =>
        {
            TxtStatus.Text = $"Yeni dosya: {args.FullPath}";
            await HandleRealtimeEventAsync(args.FullPath);
        });

        _watcher.Changed += async (_, args) => await Dispatcher.InvokeAsync(async () =>
        {
            await HandleRealtimeEventAsync(args.FullPath);
        });
    }

    private async Task HandleRealtimeEventAsync(string path)
    {
        try
        {
            var result = await ScanFileAsync(path);
            _results.Add(result);
            if (result.IsThreat)
                await MoveToQuarantineAsync(path);
        }
        catch (Exception ex)
        {
            _results.Add(new ScanResult { FilePath = path, Status = "Hata", Hash = ex.Message });
        }
    }

    private bool EnsureTargetFolderSelected()
    {
        if (string.IsNullOrWhiteSpace(_targetFolder) || !Directory.Exists(_targetFolder))
        {
            MessageBox.Show("Önce geçerli bir klasör seçin.");
            return false;
        }

        return true;
    }
}

public class ScanResult
{
    public string FilePath { get; set; } = "";
    public string Status { get; set; } = "";
    public string Hash { get; set; } = "";
    public bool IsThreat { get; set; }
}