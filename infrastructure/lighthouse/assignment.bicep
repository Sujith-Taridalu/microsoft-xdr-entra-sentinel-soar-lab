targetScope = 'resourceGroup'

@description('Resource ID of the subscription-level Lighthouse registration definition.')
param registrationDefinitionResourceId string

resource registrationAssignment 'Microsoft.ManagedServices/registrationAssignments@2022-10-01' = {
  name: guid(registrationDefinitionResourceId)
  properties: {
    registrationDefinitionId: registrationDefinitionResourceId
  }
}

output registrationAssignmentName string = registrationAssignment.name
