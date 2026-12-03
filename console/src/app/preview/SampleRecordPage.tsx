import { Link, useParams, useSearchParams } from "react-router-dom";
import { assets } from "../../../app/app/assets/page";
import AssetDetailPage, { assetFindings, relationships } from "../../../app/app/assets/[id]/page";
import FindingDetailPage, { relatedAssets } from "../../../app/app/findings/[id]/page";
import { vulnerabilities } from "../../../app/app/vulnerabilities/page";
import { openIncidents, priorityFindings } from "../app/page";

type Collection = "assets" | "findings" | "vulnerabilities" | "incidents";

export function SampleRecordPage({ collection }: { collection: Collection }) {
  const { id } = useParams();
  const [query] = useSearchParams();
  if (collection === "assets" && id === "ASSET-2041") return <AssetDetailPage />;
  if (collection === "findings" && id === "FIND-1042") return <FindingDetailPage />;

  const samples = {
    assets: [...assets, ...relationships, ...relatedAssets],
    findings: [...assetFindings, ...priorityFindings],
    vulnerabilities,
    incidents: openIncidents,
  };
  if (!id) {
    const severity = query.get("severity");
    const records = samples[collection].filter((item, index, list) =>
      list.findIndex((other) => other.id === item.id) === index &&
      (!severity || ("severity" in item && item.severity.toLowerCase() === severity)),
    );
    return (
      <main>
        <h1>Sample {collection}</h1>
        {records.length ? <ul className="sample-directory">{records.map((item) =>
          <li key={item.id}><Link to={`/preview/${collection}/${item.id}`}>{item.id}: {"title" in item ? item.title : item.name}</Link></li>,
        )}</ul> : <p>No matching examples.</p>}
      </main>
    );
  }
  const record = samples[collection].find((item) => item.id === id);
  return (
    <main>
      <h1>{record ? ("name" in record ? record.name : record.title) : "Sample record not found"}</h1>
      {record ? (
        <dl className="sample-fields">
          {Object.entries(record).map(([field, value]) => (
            <div key={field}>
              <dt>{field.replace(/([a-z])([A-Z])/g, "$1 $2")}</dt>
              <dd>{typeof value === "boolean" ? (value ? "Yes" : "No") : value}</dd>
            </div>
          ))}
        </dl>
      ) : <p>No {collection} example matches this ID.</p>}
      <Link to="/preview">Back to preview directory</Link>
    </main>
  );
}
