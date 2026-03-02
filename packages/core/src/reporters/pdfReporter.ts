import puppeteer from "puppeteer"
import fs from "fs"

export async function generatePDFReport(
  htmlPath: string,
  outputPath: string
) {

  const browser = await puppeteer.launch()
  const page = await browser.newPage()

  const html = fs.readFileSync(htmlPath, "utf-8")
  await page.setContent(html, { waitUntil: "networkidle0" })

  await page.pdf({
    path: outputPath,
    format: "A4"
  })

  await browser.close()
}