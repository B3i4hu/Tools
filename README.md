自用小工具合集

## script.ps1

**使用方式：**在powershell中使用`Import-Module script.ps1`，或者将上述命令加入到$PROFILE文件中，这样在所有的ps环境中都可以生效。

Get-Tree： 获取指定目录的内容，并以树形结构显示。类似Linux下的tree命令。

Get-Link：获取LNK文件的信息，如TargetPath、WorkingDirectory、IconLocation等。

Convert-HexToIP：将十六进制数据转换成IP地址，用于内存提取的IP的数据转换。

Convert-FromBase64：Base64快捷解码

Convert-ToBase64：Base64快捷编码

emldump：调用PyScript\emldump.py文件

oep：调用PyScript\oep.py文件



## emldump.py

用于分析eml邮件内容，提取链接、图片、二维码、附件等内容



## oep.py

用于替换PE文件入口点（EntryPoint、TLS callback）的指令，将其替换成死循环方便调试器attach.