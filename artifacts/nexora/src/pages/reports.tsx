import { useState } from "react";
import { useListReports, useGenerateReport } from "@workspace/api-client-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Download, FileText, Plus } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { ReportInputType, ReportInputFormat } from "@workspace/api-client-react";

export default function Reports() {
  const { data: reports, isLoading } = useListReports();
  const generateReport = useGenerateReport();

  const [title, setTitle] = useState("");
  const [type, setType] = useState<ReportInputType>("summary");
  const [format, setFormat] = useState<ReportInputFormat>("pdf");

  const handleGenerate = () => {
    if (!title) return;
    generateReport.mutate({ data: { title, type, format } });
    setTitle("");
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-3xl font-bold tracking-tight font-mono text-primary">REPORTS</h1>
      </div>

      <div className="grid md:grid-cols-3 gap-6">
        <Card className="bg-card border-card-border col-span-1 h-fit">
          <CardHeader>
            <CardTitle className="font-mono text-lg">Generate Report</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="title" className="font-mono text-xs text-muted-foreground">REPORT TITLE</Label>
              <Input id="title" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. Daily Security Summary" className="font-mono" />
            </div>
            
            <div className="space-y-2">
              <Label className="font-mono text-xs text-muted-foreground">REPORT TYPE</Label>
              <Select value={type} onValueChange={(v) => setType(v as ReportInputType)}>
                <SelectTrigger className="font-mono">
                  <SelectValue placeholder="Select type" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="summary">Summary</SelectItem>
                  <SelectItem value="security_assessment">Security Assessment</SelectItem>
                  <SelectItem value="device_inventory">Device Inventory</SelectItem>
                  <SelectItem value="rf_analysis">RF Analysis</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-2">
              <Label className="font-mono text-xs text-muted-foreground">FORMAT</Label>
              <Select value={format} onValueChange={(v) => setFormat(v as ReportInputFormat)}>
                <SelectTrigger className="font-mono">
                  <SelectValue placeholder="Select format" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="pdf">PDF Document</SelectItem>
                  <SelectItem value="csv">CSV Spreadsheet</SelectItem>
                  <SelectItem value="json">JSON Data</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <Button className="w-full font-mono mt-4" onClick={handleGenerate} disabled={!title || generateReport.isPending}>
              <Plus className="mr-2 h-4 w-4" /> 
              {generateReport.isPending ? "GENERATING..." : "GENERATE"}
            </Button>
          </CardContent>
        </Card>

        <Card className="bg-card border-card-border col-span-2">
          <CardHeader>
            <CardTitle className="font-mono text-lg">Report History</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="font-mono">TITLE</TableHead>
                  <TableHead className="font-mono">TYPE</TableHead>
                  <TableHead className="font-mono">DATE</TableHead>
                  <TableHead className="font-mono">STATUS</TableHead>
                  <TableHead className="text-right"></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {isLoading ? (
                  <TableRow><TableCell colSpan={5} className="text-center">Loading reports...</TableCell></TableRow>
                ) : reports?.length === 0 ? (
                  <TableRow><TableCell colSpan={5} className="text-center text-muted-foreground">No reports generated yet.</TableCell></TableRow>
                ) : (
                  reports?.map(report => (
                    <TableRow key={report.id}>
                      <TableCell className="font-medium flex items-center gap-2">
                        <FileText className="h-4 w-4 text-muted-foreground" />
                        {report.title}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="font-mono text-[10px] uppercase">{report.type.replace('_', ' ')}</Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {new Date(report.createdAt).toLocaleDateString()}
                      </TableCell>
                      <TableCell>
                        {report.status === 'ready' ? (
                          <span className="text-green-500 font-mono text-xs">READY</span>
                        ) : report.status === 'error' ? (
                          <span className="text-red-500 font-mono text-xs">FAILED</span>
                        ) : (
                          <span className="text-yellow-500 font-mono text-xs animate-pulse">GENERATING</span>
                        )}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button variant="ghost" size="sm" disabled={report.status !== 'ready'}>
                          <Download className="h-4 w-4" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
